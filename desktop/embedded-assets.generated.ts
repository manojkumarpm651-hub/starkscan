export interface EmbeddedAssetEntry {
  mimeType: string;
  base64: string;
}

export const EMBEDDED_ASSETS: Record<string, EmbeddedAssetEntry> = {};

export const EMBEDDED_ICON_BASE64 = '';
export const EMBEDDED_PNG_ICON_BASE64 = '';
