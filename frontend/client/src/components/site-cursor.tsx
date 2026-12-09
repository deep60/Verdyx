import { useEffect, useRef } from "react";
import { useLocation } from "wouter";
import { canTrackPointer } from "@/hooks/use-cursor-look";

const INTERACTIVE = "a,button,[role='button'],[role='tab'],[role='menuitem'],summary,select,label";
const TEXT_ENTRY =
  "input:not([type='checkbox'],[type='radio'],[type='button'],[type='submit'],[type='range'],[type='file']),textarea,[contenteditable='true']";

/** Pages where the yellow cursor runs. App pages (console, reports) keep the system pointer. */
const MARKETING_PATHS = ["/", "/architecture", "/pricing", "/benchmark", "/api", "/login", "/register"];

/**
 * The yellow Verdyx cursor, on the marketing pages: an arrow with a "You" tag. Over links and
 * buttons it grows and the tag says "Open". Over text fields the normal I-beam
 * comes back and this cursor hides, so typing and selecting still feel right.
 *
 * Only for a real mouse with no reduced-motion request; touch and
 * reduced-motion users keep the system pointer.
 */
export function SiteCursor() {
  const cursorRef = useRef<HTMLDivElement>(null);
  const tagRef = useRef<HTMLSpanElement>(null);
  const [location] = useLocation();
  const active = MARKETING_PATHS.includes(location);

  useEffect(() => {
    const cursor = cursorRef.current;
    const tag = tagRef.current;
    if (!active || !cursor || !tag || !canTrackPointer()) return;

    const root = document.documentElement;
    root.classList.add("site-cursor");

    let frame = 0;
    let x = 0;
    let y = 0;
    let target: Element | null = null;

    const paint = () => {
      frame = 0;
      cursor.style.transform = `translate3d(${x}px, ${y}px, 0)`;
      const typing = target?.closest(TEXT_ENTRY) != null;
      const link = target?.closest(INTERACTIVE) ?? null;
      cursor.dataset.state = typing ? "text" : link ? "link" : "idle";
      tag.textContent = link ? (link.getAttribute("data-cursor-label") ?? "Open") : "You";
    };
    const onMove = (event: PointerEvent) => {
      if (event.pointerType !== "mouse") return;
      x = event.clientX;
      y = event.clientY;
      target = event.target as Element | null;
      cursor.dataset.visible = "true";
      if (!frame) frame = requestAnimationFrame(paint);
    };
    const onLeave = (event: MouseEvent) => {
      if (event.relatedTarget === null) cursor.dataset.visible = "false";
    };

    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("mouseout", onLeave);
    return () => {
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("mouseout", onLeave);
      root.classList.remove("site-cursor");
      cursor.dataset.visible = "false";
      if (frame) cancelAnimationFrame(frame);
    };
  }, [active]);

  return (
    <div
      ref={cursorRef}
      aria-hidden="true"
      data-visible="false"
      data-state="idle"
      className="group/cursor pointer-events-none fixed left-0 top-0 z-[9999] opacity-0 transition-opacity duration-150 data-[state=text]:!opacity-0 data-[visible=true]:opacity-100"
    >
      <svg
        width="22"
        height="24"
        viewBox="0 0 22 24"
        fill="none"
        className="origin-top-left transition-transform duration-200 ease-expo-out group-data-[state=link]/cursor:scale-125"
      >
        <path
          d="M3 2l15.5 9.2-6.9 1.9-3.6 6.5L3 2z"
          fill="#F0D83A"
          stroke="#141513"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
      </svg>
      <span
        ref={tagRef}
        className="absolute left-4 top-5 whitespace-nowrap rounded-full bg-[#F0D83A] px-2 py-0.5 text-[11px] font-semibold leading-4 text-[#141513] shadow-[0_2px_8px_rgba(0,0,0,0.25)]"
      >
        You
      </span>
    </div>
  );
}
