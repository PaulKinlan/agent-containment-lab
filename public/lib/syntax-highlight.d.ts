export type HighlightLanguage = "auto" | "js" | "json" | "wire" | "plain";

export interface HighlightToken {
  type: string;
  value: string;
}

export function detectLanguage(source: string): Exclude<HighlightLanguage, "auto">;
export function tokenizeCode(source: string, language?: HighlightLanguage): HighlightToken[];
export function highlightElement(
  codeEl: HTMLElement | null,
  sourceText?: string,
  language?: HighlightLanguage,
): void;
export function highlightLines(
  preEl: HTMLElement | null,
  lines: string[],
  language?: HighlightLanguage,
  activeLineIndices?: Set<number>,
): void;
