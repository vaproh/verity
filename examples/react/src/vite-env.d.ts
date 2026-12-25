/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_VERITY_SITEKEY?: string;
  readonly VITE_VERITY_BASE_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
