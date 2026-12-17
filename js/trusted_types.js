/**
 * W3C Trusted Types (`require-trusted-types-for 'script'`) enforcement and
 * audited policy registry for Elektrine's web app and Isolated Web App (IWA).
 *
 * - Registers named policies (`elektrine-html`, `elektrine-script-url`,
 *   `elektrine-worker-url`) and an audited `default` policy.
 * - Unconditionally blocks dynamic script evaluation (`createScript` throws
 *   `TypeError`) so `eval`, `new Function`, `setTimeout(string)`, and raw
 *   `<script>.text` assignments fail closed at the browser engine boundary.
 * - Restricts `createScriptURL` to explicit same-origin allowlisted asset
 *   prefixes (`/assets/`, `/wasm/`, `/workers/`, `/vendor/`, exact `/sw.js`)
 *   and same-origin `blob:` URLs (and unconditionally blocks all dynamic
 *   script URLs in IWA mode).
 * - Sanitizes HTML passing through `elektrine-html` / `default.createHTML`
 *   while preserving LiveView morphdom, Svelte 5 templates/hydration replay
 *   (`onload`/`onerror="this.__e=event"`), `<svg>`, `<template>`, and
 *   `<iframe credentialless ...>`.
 * - Gracefully degrades to `"unsupported"` in browsers that do not implement
 *   `window.trustedTypes` (e.g. Firefox / Safari) without throwing.
 */

export const TRUSTED_TYPES_POLICIES = Object.freeze({
  default: "default",
  html: "elektrine-html",
  scriptUrl: "elektrine-script-url",
  workerUrl: "elektrine-worker-url"
})

export const ALLOWED_SCRIPT_URL_PREFIXES = Object.freeze([
  "/assets/",
  "/wasm/",
  "/workers/",
  "/sw.js",
  "/vendor/"
])

export const TRUSTED_TYPES_VIOLATION_EVENT = "elektrine:trusted-types-violation"

const UNTRUSTED_SCRIPT_URL_ERROR =
  "Untrusted script URL blocked by Elektrine Trusted Types policy"
const BLOCKED_SCRIPT_EXECUTION_ERROR =
  "Dynamic script execution is blocked by Elektrine Trusted Types policy"
const BLOCKED_IWA_SCRIPT_URL_ERROR =
  "Dynamic script URLs are blocked by Elektrine IWA Trusted Types policy"

const URL_ATTR_NAMES = new Set(["href", "src", "action", "formaction", "xlink:href", "data"])
const SMIL_ANIMATION_ATTRS = new Set(["to", "from", "values", "by"])
const SVELTE_REPLAY_ATTRS = new Set(["onload", "onerror"])
const SVELTE_REPLAY_SAFE_TAGS = new Set([
  "img",
  "link",
  "audio",
  "video",
  "source",
  "track",
  "picture"
])
const SVELTE_REPLAY_VALUE = "this.__e=event"
const STRIPPED_BLOCK_TAGS = new Set(["script", "object", "xmp", "noembed", "noframes"])
const STRIPPED_VOID_TAGS = new Set(["embed", "base"])
const FOREIGN_CONTAINER_TAGS = new Set(["svg", "math"])
const FOREIGN_STRIPPED_BLOCK_TAGS = new Set(["style", "foreignobject"])
const RAWTEXT_RCDATA_TAGS = new Set(["style", "textarea", "title", "noscript", "iframe"])
const ALL_STRIPPED_TAGS = new Set([...STRIPPED_BLOCK_TAGS, ...STRIPPED_VOID_TAGS])
const INLINE_EVENT_ATTR_RE = /^on[a-z]+$/
const SCRIPT_BLOCK_RE = /<script\b[^>]*>[\s\S]*?<\/script\s*>/gi
const DANGEROUS_BLOCK_RE = /<(script|object|xmp|noembed|noframes)\b[^>]*>[\s\S]*?<\/\1\s*>/gi
const DANGEROUS_VOID_RE = /<(?:embed|base)\b[^>]*>/gi
const STRAY_DANGEROUS_OPEN_RE = /<(?:script|object|embed|base|xmp|noembed|noframes)\b[^>]*>/gi
const STRAY_DANGEROUS_UNCLOSED_RE = /<(?:script|object|embed|base|xmp|noembed|noframes)\b[^>]*$/gi
const STRAY_DANGEROUS_CLOSE_RE = /<\/(?:script|object|embed|base|xmp|noembed|noframes)\s*>/gi
const UNSAFE_HTML_COMMENT_RE =
  /<!-->|<!--->|<!--(?:(?!-->)[\s\S])*?--!>|<!--(?:(?!-->)[\s\S])*?[<>](?:(?!-->)[\s\S])*?-->/g
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/
const RELATIVE_PLACEHOLDER_ORIGIN = "https://elektrine.invalid"
const MAX_SANITIZE_PASSES = 6
const MAX_SRCDOC_DEPTH = 4

const allowedBlobScriptUrls = new Set()

const state = {
  initialized: false,
  mode: "app",
  supported: false,
  enforced: false,
  origin: "",
  trustedTypesObj: null,
  policies: {
    default: null,
    html: null,
    scriptUrl: null,
    workerUrl: null
  },
  activePolicies: [],
  violationCount: 0,
  lastViolation: null,
  observer: null,
  spvTarget: null,
  spvHandler: null,
  dispatchTarget: null
}

const NAMED_ENTITY_MAP = {
  colon: ":",
  tab: "\t",
  newline: "\n",
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  equals: "=",
  sol: "/",
  bsol: "\\",
  plus: "+",
  semi: ";",
  lpar: "(",
  rpar: ")",
  num: "#",
  percnt: "%",
  excl: "!",
  quest: "?",
  commat: "@",
  period: ".",
  comma: ",",
  hyphen: "-",
  dash: "-",
  lowbar: "_",
  ast: "*",
  dollar: "$",
  grave: "`",
  tilde: "~",
  lcub: "{",
  rcub: "}",
  lsqb: "[",
  rsqb: "]",
  hat: "^",
  vert: "|",
  nbsp: " "
}

const NAMED_ENTITY_RE = new RegExp(
  `&(?:#x([0-9a-f]+);?|#([0-9]+);?|(${Object.keys(NAMED_ENTITY_MAP).join("|")});?)`,
  "gi"
)

function decodeHtmlEntitiesOnce(value) {
  return String(value).replace(NAMED_ENTITY_RE, (match, hex, dec, named) => {
    if (hex !== undefined) {
      const code = Number.parseInt(hex, 16)
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : ""
    }
    if (dec !== undefined) {
      const code = Number.parseInt(dec, 10)
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : ""
    }
    if (named !== undefined) {
      return NAMED_ENTITY_MAP[named.toLowerCase()] ?? match
    }
    return match
  })
}

function decodeHtmlEntities(value) {
  let decoded = String(value)
  for (let i = 0; i < 4; i += 1) {
    const next = decodeHtmlEntitiesOnce(decoded)
    if (next === decoded) break
    decoded = next
  }
  return decoded
}

function isRestrictiveSandboxCsp(rawContent) {
  if (typeof rawContent !== "string") return false
  const normalized = decodeHtmlEntities(rawContent).toLowerCase().replace(/\s+/g, " ").trim()
  if (!normalized) return false
  return (
    /(?:^|;\s*)default-src\s+'none'(?:\s*;|\s*$)/.test(normalized) &&
    /(?:^|;\s*)script-src\s+'none'(?:\s*;|\s*$)/.test(normalized)
  )
}

function findRawtextEndTag(html, startIndex, lowerTagName) {
  const needle = `</${lowerTagName}`
  const lower = html.toLowerCase()
  let searchFrom = startIndex
  while (searchFrom < html.length) {
    const idx = lower.indexOf(needle, searchFrom)
    if (idx === -1) return null
    const afterNameIdx = idx + needle.length
    if (afterNameIdx >= html.length) return null
    const boundary = html[afterNameIdx]
    if (boundary === ">" || boundary === "/" || isAsciiWhitespace(boundary)) {
      const closeGt = html.indexOf(">", afterNameIdx)
      const endTagEnd = closeGt === -1 ? html.length : closeGt + 1
      return { endTagStart: idx, endTagEnd }
    }
    searchFrom = afterNameIdx
  }
  return null
}

function getLocalTagName(lowerTagName) {
  const colonIdx = lowerTagName.lastIndexOf(":")
  return colonIdx === -1 ? lowerTagName : lowerTagName.slice(colonIdx + 1)
}

function escapeRawtextInner(lowerTagName, text) {
  if (lowerTagName === "style") {
    return text.replace(/</g, "\\3c ")
  }
  if (lowerTagName === "title" || lowerTagName === "textarea") {
    return text.replace(/</g, "&lt;")
  }
  return text
}

function isSmilAnimationTag(lowerTagName) {
  const localName = getLocalTagName(lowerTagName)
  return localName === "set" || localName.startsWith("animate")
}

function escapeAttrValue(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
}

function isDangerousUrlValue(rawValue) {
  if (!rawValue) return false
  const decoded = decodeHtmlEntities(rawValue)
  const normalized = decoded.replace(/[\u0000-\u0020\u007f]+/g, "").toLowerCase()
  return (
    normalized.startsWith("javascript:") ||
    normalized.startsWith("vbscript:") ||
    normalized.startsWith("data:text/html") ||
    normalized.startsWith("data:image/svg+xml") ||
    normalized.startsWith("data:application/xhtml+xml") ||
    normalized.startsWith("data:text/xml") ||
    normalized.startsWith("data:application/xml") ||
    normalized.startsWith("data:text/javascript") ||
    normalized.startsWith("data:application/javascript") ||
    normalized.startsWith("data:text/ecmascript")
  )
}

function isAsciiWhitespace(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f"
}

function isTagNameStart(ch) {
  const code = ch.charCodeAt(0)
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
}

function isTagNameChar(ch) {
  const code = ch.charCodeAt(0)
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    ch === "-" ||
    ch === ":" ||
    ch === "_"
  )
}

function findTagEndRespectingQuotes(html, startIndex) {
  let i = startIndex
  const len = html.length
  while (i < len) {
    const ch = html[i]
    if (ch === '"' || ch === "'") {
      const quote = ch
      i += 1
      while (i < len && html[i] !== quote) i += 1
      if (i < len) i += 1
    } else if (ch === ">") {
      return i + 1
    } else {
      i += 1
    }
  }
  return len
}

function sanitizeHtmlSinglePass(html, depth) {
  let out = ""
  let cursor = 0
  const len = html.length
  const foreignStack = []

  while (cursor < len) {
    const lt = html.indexOf("<", cursor)
    if (lt === -1) {
      out += html.slice(cursor)
      break
    }

    if (lt > cursor) {
      out += html.slice(cursor, lt)
    }

    if (lt + 1 >= len) {
      out += "<"
      cursor = len
      break
    }

    // HTML comments: preserve benign Svelte 5 / LiveView morphdom anchor comments
    // (`<!---->`, `<!--[-->`, `<!--]-->`, `<!--[!-->`) while stripping abrupt
    // (`<!-->`, `<!--->`, `--!>`) and tag-smuggling comments containing `<` or `>`.
    if (html.startsWith("<!--", lt)) {
      if (html[lt + 4] === ">") {
        cursor = lt + 5
        continue
      }
      if (html.startsWith("->", lt + 4)) {
        cursor = lt + 6
        continue
      }
      const stdEnd = html.indexOf("-->", lt + 4)
      const bangEnd = html.indexOf("--!>", lt + 4)
      if (bangEnd !== -1 && (stdEnd === -1 || bangEnd < stdEnd)) {
        cursor = bangEnd + 4
        continue
      }
      if (stdEnd === -1) {
        cursor = len
        continue
      }
      const body = html.slice(lt + 4, stdEnd)
      if (!body.includes("<") && !body.includes(">")) {
        out += html.slice(lt, stdEnd + 3)
      }
      cursor = stdEnd + 3
      continue
    }

    // Declarations / DOCTYPE / CDATA / Processing Instructions
    const nextChar = html[lt + 1]
    if (nextChar === "!" || nextChar === "?") {
      const end = html.indexOf(">", lt + 2)
      const nextCursor = end === -1 ? len : end + 1
      if (nextChar !== "?") {
        out += html.slice(lt, nextCursor)
      }
      cursor = nextCursor
      continue
    }

    // Closing tag `</...>`
    if (nextChar === "/") {
      let nameStart = lt + 2
      while (nameStart < len && isAsciiWhitespace(html[nameStart])) nameStart += 1
      let nameEnd = nameStart
      while (nameEnd < len && isTagNameChar(html[nameEnd])) nameEnd += 1
      const closeTagName = html.slice(nameStart, nameEnd).toLowerCase()
      const closeLocalName = getLocalTagName(closeTagName)
      const gt = html.indexOf(">", nameEnd)
      const nextCursor = gt === -1 ? len : gt + 1
      const inForeignContent = foreignStack.length > 0
      if (FOREIGN_CONTAINER_TAGS.has(closeLocalName)) {
        const matchIdx = foreignStack.lastIndexOf(closeLocalName)
        if (matchIdx !== -1) {
          foreignStack.length = matchIdx
        }
      }
      if (
        !ALL_STRIPPED_TAGS.has(closeTagName) &&
        !ALL_STRIPPED_TAGS.has(closeLocalName) &&
        !(inForeignContent && FOREIGN_STRIPPED_BLOCK_TAGS.has(closeLocalName))
      ) {
        out += html.slice(lt, nextCursor)
      }
      cursor = nextCursor
      continue
    }

    // Plain `<` not starting an element tag
    if (!isTagNameStart(nextChar)) {
      out += "<"
      cursor = lt + 1
      continue
    }

    // Opening tag `<tagName ...>`
    let nameEnd = lt + 1
    while (nameEnd < len && isTagNameChar(html[nameEnd])) nameEnd += 1
    const tagName = html.slice(lt + 1, nameEnd)
    const lowerTagName = tagName.toLowerCase()
    const localTagName = getLocalTagName(lowerTagName)
    const inForeignContent = foreignStack.length > 0

    if (
      STRIPPED_BLOCK_TAGS.has(lowerTagName) ||
      STRIPPED_BLOCK_TAGS.has(localTagName) ||
      (inForeignContent && FOREIGN_STRIPPED_BLOCK_TAGS.has(localTagName))
    ) {
      const openEnd = findTagEndRespectingQuotes(html, nameEnd)
      const isSelfClosingTag = /\/\s*>$/.test(html.slice(lt, openEnd))
      if (isSelfClosingTag) {
        cursor = openEnd
      } else {
        const endMatch = findRawtextEndTag(html, openEnd, lowerTagName)
        // Stray unclosed dangerous tag: drop the tag itself without eating siblings
        cursor = endMatch ? endMatch.endTagEnd : openEnd
      }
      continue
    }

    if (STRIPPED_VOID_TAGS.has(lowerTagName) || STRIPPED_VOID_TAGS.has(localTagName)) {
      cursor = findTagEndRespectingQuotes(html, nameEnd)
      continue
    }

    let pos = nameEnd
    let modified = false
    let selfClosing = false
    let metaHttpEquiv = null
    let metaContent = null
    const keptAttrs = []

    while (pos < len) {
      while (pos < len && (isAsciiWhitespace(html[pos]) || html[pos] === "/")) {
        if (html[pos] === "/" && html[pos + 1] === ">") {
          selfClosing = true
          pos += 1
          break
        }
        pos += 1
      }

      if (pos >= len || html[pos] === ">") {
        if (pos < len && html[pos] === ">") pos += 1
        break
      }

      const attrStart = pos
      while (
        pos < len &&
        !isAsciiWhitespace(html[pos]) &&
        html[pos] !== "=" &&
        html[pos] !== ">" &&
        html[pos] !== "/"
      ) {
        pos += 1
      }
      const attrName = html.slice(attrStart, pos)
      if (!attrName) {
        pos += 1
        continue
      }

      let afterName = pos
      while (afterName < len && isAsciiWhitespace(html[afterName])) afterName += 1

      let hasValue = false
      let rawValue = ""
      let attrEnd = pos

      if (afterName < len && html[afterName] === "=") {
        hasValue = true
        let valPos = afterName + 1
        while (valPos < len && isAsciiWhitespace(html[valPos])) valPos += 1

        if (valPos < len && (html[valPos] === '"' || html[valPos] === "'")) {
          const quote = html[valPos]
          const contentStart = valPos + 1
          let contentEnd = contentStart
          while (contentEnd < len && html[contentEnd] !== quote) contentEnd += 1
          rawValue = html.slice(contentStart, contentEnd)
          attrEnd = contentEnd < len ? contentEnd + 1 : len
        } else {
          const contentStart = valPos
          let contentEnd = contentStart
          while (contentEnd < len && !isAsciiWhitespace(html[contentEnd]) && html[contentEnd] !== ">") {
            contentEnd += 1
          }
          rawValue = html.slice(contentStart, contentEnd)
          attrEnd = contentEnd
        }
        pos = attrEnd
      } else {
        attrEnd = pos
      }

      const lowerAttr = attrName.toLowerCase()
      const attrSlice = html.slice(attrStart, attrEnd)

      if (INLINE_EVENT_ATTR_RE.test(lowerAttr)) {
        const isAllowedSvelteReplay =
          hasValue &&
          SVELTE_REPLAY_SAFE_TAGS.has(lowerTagName) &&
          SVELTE_REPLAY_ATTRS.has(lowerAttr) &&
          rawValue === SVELTE_REPLAY_VALUE
        if (isAllowedSvelteReplay) {
          keptAttrs.push(attrSlice)
        } else {
          modified = true
        }
        continue
      }

      if (hasValue && URL_ATTR_NAMES.has(lowerAttr) && isDangerousUrlValue(rawValue)) {
        modified = true
        continue
      }

      if (isSmilAnimationTag(lowerTagName) && SMIL_ANIMATION_ATTRS.has(lowerAttr)) {
        modified = true
        continue
      }

      if (lowerTagName === "meta") {
        if (lowerAttr === "http-equiv") {
          metaHttpEquiv = hasValue ? decodeHtmlEntities(rawValue) : ""
        } else if (lowerAttr === "content") {
          metaContent = hasValue ? rawValue : ""
        }
      }

      if (lowerAttr === "srcdoc") {
        if (!hasValue || depth >= MAX_SRCDOC_DEPTH) {
          modified = true
          continue
        }
        const decodedDoc = decodeHtmlEntities(rawValue)
        const sanitizedDoc = sanitizeTrustedHtmlInternal(decodedDoc, depth + 1)
        if (sanitizedDoc !== decodedDoc) {
          modified = true
          keptAttrs.push(`srcdoc="${escapeAttrValue(sanitizedDoc)}"`)
        } else {
          keptAttrs.push(attrSlice)
        }
        continue
      }

      keptAttrs.push(attrSlice)
    }

    if (lowerTagName === "meta" && metaHttpEquiv !== null) {
      const isAllowedEmailCsp =
        metaHttpEquiv.trim().toLowerCase() === "content-security-policy" &&
        isRestrictiveSandboxCsp(metaContent)
      if (!isAllowedEmailCsp) {
        cursor = pos
        continue
      }
    }

    if (!modified) {
      out += html.slice(lt, pos)
    } else {
      const attrsPart = keptAttrs.length > 0 ? ` ${keptAttrs.join(" ")}` : ""
      const closingPart = selfClosing ? " /" : ""
      out += `<${tagName}${attrsPart}${closingPart}>`
    }

    if (!selfClosing && FOREIGN_CONTAINER_TAGS.has(localTagName)) {
      foreignStack.push(localTagName)
      cursor = pos
      continue
    }

    if (!selfClosing && foreignStack.length === 0 && RAWTEXT_RCDATA_TAGS.has(lowerTagName)) {
      const endMatch = findRawtextEndTag(html, pos, lowerTagName)
      if (endMatch) {
        const inner = html.slice(pos, endMatch.endTagStart)
        if (lowerTagName === "noscript" || lowerTagName === "iframe") {
          out += sanitizeTrustedHtmlInternal(inner, depth + 1)
        } else {
          out += escapeRawtextInner(lowerTagName, inner)
        }
        out += html.slice(endMatch.endTagStart, endMatch.endTagEnd)
        cursor = endMatch.endTagEnd
      } else {
        const rest = html.slice(pos)
        if (lowerTagName === "noscript" || lowerTagName === "iframe") {
          out += sanitizeTrustedHtmlInternal(rest, depth + 1)
        } else {
          out += escapeRawtextInner(lowerTagName, rest)
        }
        cursor = len
      }
      continue
    }

    cursor = pos
  }

  return out
}

function sanitizeTrustedHtmlInternal(rawHtml, depth) {
  if (rawHtml == null) return ""
  let html = String(rawHtml)
  if (html.length === 0) return ""

  let converged = false
  for (let pass = 0; pass < MAX_SANITIZE_PASSES; pass += 1) {
    const prev = html
    html = html
      .replace(UNSAFE_HTML_COMMENT_RE, "")
      .replace(SCRIPT_BLOCK_RE, "")
      .replace(DANGEROUS_BLOCK_RE, "")
      .replace(DANGEROUS_VOID_RE, "")
    html = sanitizeHtmlSinglePass(html, depth)
    html = html
      .replace(UNSAFE_HTML_COMMENT_RE, "")
      .replace(SCRIPT_BLOCK_RE, "")
      .replace(DANGEROUS_BLOCK_RE, "")
      .replace(STRAY_DANGEROUS_OPEN_RE, "")
      .replace(STRAY_DANGEROUS_UNCLOSED_RE, "")
      .replace(STRAY_DANGEROUS_CLOSE_RE, "")
    if (html === prev) {
      converged = true
      break
    }
  }

  return converged ? html : ""
}

/**
 * Sanitizes HTML for Trusted Types `createHTML` sinks while preserving
 * LiveView morphdom patches, Svelte 5 templates (`<template>`, `<svg>`,
 * `<iframe credentialless ...>`), and Svelte's CSP-hashed SSR replay handlers
 * (`onload`/`onerror="this.__e=event"`).
 */
export function sanitizeTrustedHtml(rawHtml) {
  return sanitizeTrustedHtmlInternal(rawHtml, 0)
}

function normalizeOrigin(origin) {
  if (typeof origin !== "string") return ""
  const trimmed = origin.trim()
  if (!trimmed || trimmed === "null") return ""
  try {
    const parsed = new URL(trimmed)
    if (parsed.origin && parsed.origin !== "null") {
      return parsed.origin
    }
    return trimmed.replace(/\/+$/, "")
  } catch {
    return ""
  }
}

function extractRawPathForTraversalCheck(urlStr, isAbsolute) {
  let pathPart = urlStr
  if (isAbsolute) {
    const schemeEnd = urlStr.indexOf("://")
    if (schemeEnd === -1) return null
    const firstSlash = urlStr.indexOf("/", schemeEnd + 3)
    if (firstSlash === -1) return "/"
    pathPart = urlStr.slice(firstSlash)
  }
  const queryIdx = pathPart.indexOf("?")
  const hashIdx = pathPart.indexOf("#")
  let end = pathPart.length
  if (queryIdx !== -1 && queryIdx < end) end = queryIdx
  if (hashIdx !== -1 && hashIdx < end) end = hashIdx
  return pathPart.slice(0, end)
}

function hasPathTraversal(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0) return true
  if (rawPath.includes("\\")) return true
  const segments = rawPath.split("/")
  for (const segment of segments) {
    if (segment === "..") return true
    if (/%2e/i.test(segment) || /%2f/i.test(segment) || /%5c/i.test(segment)) {
      let decoded
      try {
        decoded = decodeURIComponent(segment)
      } catch {
        return true
      }
      if (
        decoded === ".." ||
        decoded.includes("/") ||
        decoded.includes("\\") ||
        decoded.includes("..")
      ) {
        return true
      }
    }
  }
  return false
}

function isAllowlistedScriptPathname(pathname) {
  if (typeof pathname !== "string") return false
  for (const prefix of ALLOWED_SCRIPT_URL_PREFIXES) {
    if (prefix === "/sw.js") {
      if (pathname === "/sw.js") return true
    } else if (pathname.startsWith(prefix) && pathname.length > prefix.length) {
      return true
    }
  }
  return false
}

/**
 * Explicitly allowlists a same-origin `blob:` script URL created by trusted
 * internal callers (such as the WASM enclave dedicated Worker) so
 * `validateTrustedScriptUrl` accepts ONLY registered blob script URLs and
 * rejects arbitrary same-origin `blob:` URLs.
 */
export function registerAllowedBlobScriptUrl(rawUrl) {
  if (rawUrl == null) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }
  const urlStr = rawUrl instanceof URL ? rawUrl.href : String(rawUrl)
  if (
    !/^blob:/i.test(urlStr) ||
    urlStr !== urlStr.trim() ||
    CONTROL_CHAR_RE.test(urlStr) ||
    urlStr.includes("\\")
  ) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }
  let parsed
  try {
    parsed = new URL(urlStr)
  } catch {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }
  if (parsed.protocol !== "blob:" || !parsed.origin || parsed.origin === "null") {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }
  const expectedPrefix = `blob:${parsed.origin}/`
  if (!urlStr.startsWith(expectedPrefix) || urlStr.length <= expectedPrefix.length) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }
  allowedBlobScriptUrls.add(urlStr)
  return urlStr
}

export function revokeAllowedBlobScriptUrl(rawUrl) {
  if (rawUrl == null) return
  const urlStr = rawUrl instanceof URL ? rawUrl.href : String(rawUrl)
  allowedBlobScriptUrls.delete(urlStr)
}

export function isAllowedBlobScriptUrl(rawUrl) {
  if (rawUrl == null) return false
  const urlStr = rawUrl instanceof URL ? rawUrl.href : String(rawUrl)
  return allowedBlobScriptUrls.has(urlStr)
}

/**
 * Validates a script or worker URL against Elektrine's Trusted Types allowlist.
 *
 * Accepts:
 * - Same-origin paths under `/assets/`, `/wasm/`, `/workers/`, `/vendor/`, or
 *   exact `/sw.js` (with optional `?query` / `#hash`, no `..` traversal, no `//`).
 * - Same-origin `blob:` URLs explicitly registered via `registerAllowedBlobScriptUrl()`.
 *
 * Rejects everything else with `TypeError`.
 */
export function validateTrustedScriptUrl(rawUrl, origin) {
  if (rawUrl == null) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  const urlStr = rawUrl instanceof URL ? rawUrl.href : String(rawUrl)
  if (
    urlStr.length === 0 ||
    urlStr !== urlStr.trim() ||
    CONTROL_CHAR_RE.test(urlStr) ||
    urlStr.includes("\\") ||
    urlStr.startsWith("//")
  ) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  const effectiveOrigin = normalizeOrigin(
    origin !== undefined
      ? origin
      : typeof globalThis.location !== "undefined"
        ? globalThis.location?.origin
        : ""
  )

  // Allow ONLY explicitly registered same-origin blob: URLs (e.g. Dedicated Enclave Worker)
  if (/^blob:/i.test(urlStr)) {
    if (!effectiveOrigin) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    const expectedPrefix = `blob:${effectiveOrigin}/`
    if (!urlStr.startsWith(expectedPrefix) || urlStr.length <= expectedPrefix.length) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    let parsedBlob
    try {
      parsedBlob = new URL(urlStr)
    } catch {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    if (parsedBlob.protocol !== "blob:" || parsedBlob.origin !== effectiveOrigin) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    if (!allowedBlobScriptUrls.has(urlStr)) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    return urlStr
  }

  const isAbsolute = SCHEME_PREFIX_RE.test(urlStr)

  if (isAbsolute) {
    if (!effectiveOrigin) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    const rawPath = extractRawPathForTraversalCheck(urlStr, true)
    if (hasPathTraversal(rawPath)) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    let parsed
    try {
      parsed = new URL(urlStr)
    } catch {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.origin !== effectiveOrigin ||
      !isAllowlistedScriptPathname(parsed.pathname)
    ) {
      throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
    }
    return urlStr
  }

  // Root-relative paths only (no bare relative segments or protocol-relative `//`)
  if (!urlStr.startsWith("/")) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  const rawPath = extractRawPathForTraversalCheck(urlStr, false)
  if (hasPathTraversal(rawPath)) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  let parsed
  try {
    parsed = new URL(urlStr, effectiveOrigin || RELATIVE_PLACEHOLDER_ORIGIN)
  } catch {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  if (!isAllowlistedScriptPathname(parsed.pathname)) {
    throw new TypeError(UNTRUSTED_SCRIPT_URL_ERROR)
  }

  return urlStr
}

function cleanupListeners() {
  if (state.observer && typeof state.observer.disconnect === "function") {
    try {
      state.observer.disconnect()
    } catch {
      // Ignore cleanup errors
    }
  }
  state.observer = null

  if (
    state.spvTarget &&
    state.spvHandler &&
    typeof state.spvTarget.removeEventListener === "function"
  ) {
    try {
      state.spvTarget.removeEventListener("securitypolicyviolation", state.spvHandler)
    } catch {
      // Ignore cleanup errors
    }
  }
  state.spvTarget = null
  state.spvHandler = null
}

function isTrustedTypesDirective(directive) {
  const normalized = String(directive || "").toLowerCase()
  return (
    normalized.includes("trusted-types") ||
    normalized.includes("require-trusted-types-for")
  )
}

function recordViolation(violation) {
  state.violationCount += 1
  state.lastViolation = violation

  const target = state.dispatchTarget
  if (target && typeof target.dispatchEvent === "function" && typeof CustomEvent === "function") {
    try {
      target.dispatchEvent(
        new CustomEvent(TRUSTED_TYPES_VIOLATION_EVENT, {
          detail: {
            violation,
            violationCount: state.violationCount,
            lastViolation: state.lastViolation
          }
        })
      )
    } catch {
      // Ignore dispatch failures in restricted contexts
    }
  }
}

function tryCreatePolicy(tt, name, rules) {
  try {
    const policy = tt.createPolicy(name, rules)
    return policy || null
  } catch {
    return null
  }
}

/**
 * Initializes Elektrine's W3C Trusted Types policies and CSP violation telemetry.
 * Idempotent for the same `trustedTypesObj` and `mode`.
 */
export function initTrustedTypes({
  mode = "app",
  trustedTypesObj,
  locationObj,
  reportingObserverCtor,
  eventTarget,
  dispatchTarget
} = {}) {
  const resolvedMode = mode === "iwa" ? "iwa" : "app"
  const tt =
    trustedTypesObj !== undefined
      ? trustedTypesObj
      : typeof globalThis.trustedTypes !== "undefined"
        ? globalThis.trustedTypes
        : null

  const loc =
    locationObj !== undefined
      ? locationObj
      : typeof globalThis.location !== "undefined"
        ? globalThis.location
        : null

  const obsCtor =
    reportingObserverCtor !== undefined
      ? reportingObserverCtor
      : typeof globalThis.ReportingObserver === "function"
        ? globalThis.ReportingObserver
        : null

  const spvTarget =
    eventTarget !== undefined
      ? eventTarget
      : typeof globalThis.document !== "undefined"
        ? globalThis.document
        : null

  const resolvedDispatchTarget =
    dispatchTarget !== undefined
      ? dispatchTarget
      : typeof globalThis.window !== "undefined"
        ? globalThis.window
        : typeof globalThis.dispatchEvent === "function"
          ? globalThis
          : null

  if (state.initialized && state.trustedTypesObj === tt && state.mode === resolvedMode) {
    return getTrustedTypesStatus()
  }

  cleanupListeners()

  const origin = normalizeOrigin(loc?.origin || "")
  state.initialized = true
  state.mode = resolvedMode
  state.origin = origin
  state.trustedTypesObj = tt
  state.policies = {
    default: null,
    html: null,
    scriptUrl: null,
    workerUrl: null
  }
  state.activePolicies = []
  state.violationCount = 0
  state.lastViolation = null
  state.dispatchTarget = resolvedDispatchTarget

  if (!tt || typeof tt.createPolicy !== "function") {
    state.supported = false
    state.enforced = false
    return getTrustedTypesStatus()
  }

  state.supported = true

  const createScriptUrlRule =
    resolvedMode === "iwa"
      ? () => {
          throw new TypeError(BLOCKED_IWA_SCRIPT_URL_ERROR)
        }
      : (url) => validateTrustedScriptUrl(url, origin)

  const htmlPolicy = tryCreatePolicy(tt, TRUSTED_TYPES_POLICIES.html, {
    createHTML: (input) => sanitizeTrustedHtml(input)
  })
  if (htmlPolicy) {
    state.policies.html = htmlPolicy
    state.activePolicies.push(TRUSTED_TYPES_POLICIES.html)
  }

  const scriptUrlPolicy = tryCreatePolicy(tt, TRUSTED_TYPES_POLICIES.scriptUrl, {
    createScriptURL: createScriptUrlRule
  })
  if (scriptUrlPolicy) {
    state.policies.scriptUrl = scriptUrlPolicy
    state.activePolicies.push(TRUSTED_TYPES_POLICIES.scriptUrl)
  }

  const workerUrlPolicy = tryCreatePolicy(tt, TRUSTED_TYPES_POLICIES.workerUrl, {
    createScriptURL: createScriptUrlRule
  })
  if (workerUrlPolicy) {
    state.policies.workerUrl = workerUrlPolicy
    state.activePolicies.push(TRUSTED_TYPES_POLICIES.workerUrl)
  }

  if (!tt.defaultPolicy) {
    const defaultPolicy = tryCreatePolicy(tt, TRUSTED_TYPES_POLICIES.default, {
      createHTML: (input) => sanitizeTrustedHtml(input),
      createScript: () => {
        throw new TypeError(BLOCKED_SCRIPT_EXECUTION_ERROR)
      },
      createScriptURL: createScriptUrlRule
    })
    if (defaultPolicy) {
      state.policies.default = defaultPolicy
      state.activePolicies.push(TRUSTED_TYPES_POLICIES.default)
    }
  } else {
    state.policies.default = tt.defaultPolicy
    state.activePolicies.push(TRUSTED_TYPES_POLICIES.default)
  }

  state.enforced = state.activePolicies.length > 0

  if (typeof obsCtor === "function") {
    try {
      const observer = new obsCtor(
        (reports) => {
          for (const report of reports || []) {
            const body = report?.body || report
            const directive = body?.effectiveDirective || body?.violatedDirective || ""
            if (!isTrustedTypesDirective(directive)) continue
            recordViolation({
              source: "reporting-observer",
              directive: String(directive),
              blockedURI: String(body?.blockedURL || body?.blockedURI || ""),
              sample: String(body?.sample || ""),
              sourceFile: String(body?.sourceFile || ""),
              lineNumber: body?.lineNumber ?? null,
              columnNumber: body?.columnNumber ?? null,
              disposition: String(body?.disposition || "enforce"),
              timestamp: new Date().toISOString()
            })
          }
        },
        { types: ["csp-violation"], buffered: true }
      )
      observer.observe()
      state.observer = observer
    } catch {
      // ReportingObserver may not support `csp-violation` in some browsers
    }
  }

  if (spvTarget && typeof spvTarget.addEventListener === "function") {
    const spvHandler = (event) => {
      const directive = event?.effectiveDirective || event?.violatedDirective || ""
      if (!isTrustedTypesDirective(directive)) return
      recordViolation({
        source: "securitypolicyviolation",
        directive: String(directive),
        blockedURI: String(event?.blockedURI || ""),
        sample: String(event?.sample || ""),
        sourceFile: String(event?.sourceFile || ""),
        lineNumber: event?.lineNumber ?? null,
        columnNumber: event?.columnNumber ?? null,
        disposition: String(event?.disposition || "enforce"),
        timestamp: new Date().toISOString()
      })
    }
    spvTarget.addEventListener("securitypolicyviolation", spvHandler)
    state.spvTarget = spvTarget
    state.spvHandler = spvHandler
  }

  return getTrustedTypesStatus()
}

/**
 * Wraps HTML through the registered `elektrine-html` (or `default`) Trusted
 * Types policy, falling back to `sanitizeTrustedHtml` in unsupported browsers.
 */
export function createTrustedHtml(html) {
  if (state.policies.html && typeof state.policies.html.createHTML === "function") {
    return state.policies.html.createHTML(html)
  }
  if (state.policies.default && typeof state.policies.default.createHTML === "function") {
    return state.policies.default.createHTML(html)
  }
  return sanitizeTrustedHtml(html)
}

/**
 * Wraps a script URL through the registered `elektrine-script-url` (or `default`)
 * Trusted Types policy, validating against Elektrine's allowlist even when the
 * browser does not support Trusted Types.
 */
export function createTrustedScriptUrl(url, origin) {
  if (
    state.policies.scriptUrl &&
    typeof state.policies.scriptUrl.createScriptURL === "function"
  ) {
    return state.policies.scriptUrl.createScriptURL(url)
  }
  if (
    state.policies.default &&
    typeof state.policies.default.createScriptURL === "function"
  ) {
    return state.policies.default.createScriptURL(url)
  }
  if (state.mode === "iwa") {
    throw new TypeError(BLOCKED_IWA_SCRIPT_URL_ERROR)
  }
  return validateTrustedScriptUrl(url, origin !== undefined ? origin : state.origin)
}

/**
 * Wraps a worker URL through the registered `elektrine-worker-url` (or `default`)
 * Trusted Types policy, validating against Elektrine's allowlist even when the
 * browser does not support Trusted Types.
 */
export function createTrustedWorkerUrl(url, origin) {
  if (
    state.policies.workerUrl &&
    typeof state.policies.workerUrl.createScriptURL === "function"
  ) {
    return state.policies.workerUrl.createScriptURL(url)
  }
  if (
    state.policies.default &&
    typeof state.policies.default.createScriptURL === "function"
  ) {
    return state.policies.default.createScriptURL(url)
  }
  if (state.mode === "iwa") {
    throw new TypeError(BLOCKED_IWA_SCRIPT_URL_ERROR)
  }
  return validateTrustedScriptUrl(url, origin !== undefined ? origin : state.origin)
}

/**
 * Returns live Trusted Types enforcement status and violation counters.
 */
export function getTrustedTypesStatus() {
  return {
    supported: state.supported,
    enforced: state.enforced,
    activePolicies: [...state.activePolicies],
    violationCount: state.violationCount,
    lastViolation: state.lastViolation ? { ...state.lastViolation } : null
  }
}

/**
 * Runs a live self-test verifying that dynamic script creation and raw
 * `<script>.text` assignment are rejected with `TypeError`.
 */
export function runTrustedTypesSelfTest({ trustedTypesObj, documentObj } = {}) {
  const tt =
    trustedTypesObj !== undefined
      ? trustedTypesObj
      : state.trustedTypesObj ||
        (typeof globalThis.trustedTypes !== "undefined" ? globalThis.trustedTypes : null)

  const doc =
    documentObj !== undefined
      ? documentObj
      : typeof globalThis.document !== "undefined"
        ? globalThis.document
        : null

  if (!tt || typeof tt.createPolicy !== "function") {
    return {
      ok: false,
      supported: false,
      enforced: false,
      blocked: false,
      policyBlocked: false,
      domSinkTested: false,
      domSinkBlocked: false,
      scriptUrlBlocked: false,
      reason: "unsupported",
      message: "Browser does not support W3C Trusted Types."
    }
  }

  const defaultPolicy = tt.defaultPolicy || state.policies.default
  let policyBlocked = false
  let scriptUrlBlocked = false
  let domSinkTested = false
  let domSinkBlocked = false
  let errorName = null

  if (defaultPolicy && typeof defaultPolicy.createScript === "function") {
    try {
      defaultPolicy.createScript("1+1")
    } catch (err) {
      if (err instanceof TypeError) {
        policyBlocked = true
        errorName = err.name
      }
    }
  }

  if (defaultPolicy && typeof defaultPolicy.createScriptURL === "function") {
    try {
      defaultPolicy.createScriptURL("https://untrusted.invalid/xss.js")
    } catch (err) {
      if (err instanceof TypeError) {
        scriptUrlBlocked = true
      }
    }
  }

  if (doc && typeof doc.createElement === "function") {
    domSinkTested = true
    const detachedScript = doc.createElement("script")
    try {
      // Never appended to the document; tests browser-engine TrustedScript enforcement.
      detachedScript.text = "1+1"
    } catch (err) {
      if (err instanceof TypeError) {
        domSinkBlocked = true
        errorName = err.name
      }
    }
  }

  const blocked = domSinkTested ? domSinkBlocked && policyBlocked : policyBlocked
  const ok = blocked && scriptUrlBlocked

  let reason = "enforced"
  let message =
    "Trusted Types lock verified: browser rejected dynamic script execution and untrusted script URLs with TypeError."
  if (!policyBlocked) {
    reason = "policy_not_blocking"
    message = "Trusted Types default policy did not block createScript with TypeError."
  } else if (domSinkTested && !domSinkBlocked) {
    reason = "csp_not_enforcing"
    message =
      "Trusted Types policy is active, but the browser allowed raw <script>.text assignment (check CSP require-trusted-types-for 'script')."
  } else if (!scriptUrlBlocked) {
    reason = "script_url_not_blocking"
    message = "Trusted Types default policy did not block untrusted script URLs."
  }

  return {
    ok,
    supported: true,
    enforced: blocked,
    blocked,
    policyBlocked,
    domSinkTested,
    domSinkBlocked,
    scriptUrlBlocked,
    errorName,
    reason,
    message
  }
}
