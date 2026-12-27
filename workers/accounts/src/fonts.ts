const weights = [400, 600, 700] as const;
export type FontFiles = Record<typeof weights[number], Uint8Array<ArrayBuffer>>;

export const fontPaths = weights.map(weight => `/assets/plex-1.3.6-${weight}.woff2`);
export const fontPreload = `<${fontPaths[0]}>; rel=preload; as=font; type="font/woff2"; crossorigin`;
export const fontStyles = weights.map((weight, i) =>
  `@font-face{font-family:"IBM Plex Sans";font-style:normal;font-weight:${weight};font-display:swap;src:url(${fontPaths[i]}) format("woff2")}`
).join('\n');

export function fontFile(path: string, files: FontFiles | undefined) {
  const weight = weights[fontPaths.indexOf(path)];
  return weight === undefined ? undefined : files?.[weight];
}
