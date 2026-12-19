import { extendTailwindMerge } from "tailwind-merge";

export const cx = extendTailwindMerge({});

export function sortCx<
  T extends Record<
    string,
    string | number | Record<string, string | number | Record<string, string | number>>
  >,
>(classes: T): T {
  return classes;
}
