/// <reference types="vite/client" />

// Ambient module declaration so `vue-tsc` understands single-file component
// imports (`import Foo from './Foo.vue'`).
declare module '*.vue' {
  import type { DefineComponent } from 'vue'
  const component: DefineComponent<Record<string, unknown>, Record<string, unknown>, unknown>
  export default component
}

// Typed access to the build-time env vars this app reads.
interface ImportMetaEnv {
  readonly VITE_API_BASE?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
