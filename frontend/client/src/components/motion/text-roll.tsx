import type { ReactNode } from "react";

/**
 * A label that rolls up and is replaced by a copy of itself on hover or keyboard
 * focus. The parent must carry the `group` class. The copy is aria-hidden, so
 * screen readers read the label once.
 */
export function TextRoll({ children }: { children: ReactNode }) {
  return (
    <span className="relative block overflow-hidden">
      <span className="block transition-transform duration-300 ease-expo-out group-hover:-translate-y-full group-focus-visible:-translate-y-full">
        {children}
      </span>
      <span
        aria-hidden="true"
        className="absolute inset-0 block translate-y-full transition-transform duration-300 ease-expo-out group-hover:translate-y-0 group-focus-visible:translate-y-0"
      >
        {children}
      </span>
    </span>
  );
}
