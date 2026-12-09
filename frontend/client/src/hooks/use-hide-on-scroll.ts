import { useEffect, useState } from "react";

/**
 * True while the header should be tucked away: the page is scrolled past
 * `offset` and the last movement was downward. Scrolling up, being near the top,
 * or moving the mouse to the top edge brings it back.
 */
export function useHideOnScroll(offset = 96, edge = 72): boolean {
  const [hidden, setHidden] = useState(false);

  useEffect(() => {
    let last = window.scrollY;

    const update = () => {
      const y = window.scrollY;
      const delta = y - last;
      if (y <= offset) setHidden(false);
      else if (delta > 6) setHidden(true);
      else if (delta < -6) setHidden(false);
      if (Math.abs(delta) > 6 || y <= offset) last = y;
    };
    const onPointer = (event: PointerEvent) => {
      if (event.pointerType === "mouse" && event.clientY <= edge) setHidden(false);
    };

    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("pointermove", onPointer, { passive: true });
    return () => {
      window.removeEventListener("scroll", update);
      window.removeEventListener("pointermove", onPointer);
    };
  }, [offset, edge]);

  return hidden;
}
