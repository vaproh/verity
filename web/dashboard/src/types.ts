import type { ConsolePage } from "./routes";

/** Context handed to every page mount by the shell. */
export interface PageCtx {
  page: ConsolePage;
  /** Page container inside <main>. Replaced on navigation. */
  root: HTMLElement;
  /** The <main> element (focus target on navigation). */
  main: HTMLElement;
  /** False once the user navigated away from this page instance. */
  isCurrent: () => boolean;
  /** Put the primary contextual action in the top bar. */
  setTopAction: (node: HTMLElement | null) => void;
  /** Register a teardown callback (run on navigation or re-render). */
  onCleanup: (fn: () => void) => void;
  navigate: (page: ConsolePage) => void;
  /** Re-render the current page (reloads data from the server). */
  reload: () => void;
}

export type PageMount = (ctx: PageCtx) => void;
