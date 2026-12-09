import { useEffect, type RefObject } from "react";

/** True on a device with a real mouse and no reduced-motion request. */
export function canTrackPointer(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return (
    window.matchMedia("(hover: hover) and (pointer: fine)").matches &&
    !window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Points an element's "gaze" at the mouse. Writes --look-x / --look-y (unitless,
 * capped at `max`) on the element, so consumers can translate by
 * calc(var(--look-x) * 1px) without a React re-render per mouse move.
 * Does nothing for touch or reduced-motion users; the pupil stays centred.
 */
export function useCursorLook(ref: RefObject<Element | null>, max: number) {
  useEffect(() => {
    const el = ref.current as (HTMLElement | SVGElement) | null;
    if (!el || !canTrackPointer()) return;

    let frame = 0;
    let px = 0;
    let py = 0;

    const apply = () => {
      frame = 0;
      const box = el.getBoundingClientRect();
      const dx = px - (box.left + box.width / 2);
      const dy = py - (box.top + box.height / 2);
      const dist = Math.hypot(dx, dy) || 1;
      // Ease the pull in over the first 160px so the pupil doesn't jump to the rim.
      const pull = Math.min(1, dist / 160);
      el.style.setProperty("--look-x", String((dx / dist) * max * pull));
      el.style.setProperty("--look-y", String((dy / dist) * max * pull));
    };

    const onMove = (event: PointerEvent) => {
      px = event.clientX;
      py = event.clientY;
      if (!frame) frame = requestAnimationFrame(apply);
    };

    window.addEventListener("pointermove", onMove, { passive: true });
    return () => {
      window.removeEventListener("pointermove", onMove);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [ref, max]);
}
