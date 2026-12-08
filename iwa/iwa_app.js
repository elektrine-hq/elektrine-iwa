import "./iwa.css";
import { mount } from "svelte";
import IwaApp from "./IwaApp.svelte";
import {
  getTrustedTypesStatus,
  initTrustedTypes,
  runTrustedTypesSelfTest,
} from "../js/trusted_types.js";

function installIwaTrustedTypesPolicy() {
  initTrustedTypes({ mode: "iwa" });
  if (typeof globalThis.window !== "undefined") {
    globalThis.window.__elektrineTrustedTypes = {
      getStatus: getTrustedTypesStatus,
      runSelfTest: runTrustedTypesSelfTest,
    };
  }
}

export function mountElektrineIwa(target = document.getElementById("iwa-root")) {
  installIwaTrustedTypesPolicy();
  if (!target) {
    throw new Error("Missing #iwa-root mount target");
  }
  return mount(IwaApp, { target });
}

if (typeof document !== "undefined") {
  const root = document.getElementById("iwa-root");
  if (root) {
    mountElektrineIwa(root);
  }
}
