import {
  destroyWidget,
  getWidgetResponse,
  renderWidget,
  resetWidget,
  VerityInstance,
  VerityOptions,
} from "./widget";

declare const __VERITY_VERSION__: string;

interface VerityGlobal {
  version: string;
  __verity: true;
  render(target: string | Element, options: VerityOptions): VerityInstance;
  reset(target: string | Element): Promise<void>;
  destroy(target: string | Element): void;
  getResponse(target: string | Element): string | null;
}

const version = typeof __VERITY_VERSION__ !== "undefined" ? __VERITY_VERSION__ : "1.0.0";
const g = globalThis as unknown as { Verity?: VerityGlobal };

// Guard against loading widget.js twice: the first copy wins, the second is a no-op.
if (!(g.Verity && g.Verity.__verity)) {
  g.Verity = {
    version,
    __verity: true,
    render: (target, options) => renderWidget(target, options),
    reset: (target) => resetWidget(target),
    destroy: (target) => destroyWidget(target),
    getResponse: (target) => getWidgetResponse(target),
  };
}
