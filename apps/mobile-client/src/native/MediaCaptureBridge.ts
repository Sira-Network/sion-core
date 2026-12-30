import { NativeModules } from "react-native";

export interface CapturedPhoto {
  rawImageBase64: string;
  rgbWidth: number;
  rgbHeight: number;
  rgbPreviewBase64: string;
}

export interface CapturedVoiceNote {
  bcp47Lang: string;
  durationMs: number;
  audioMimeType: "audio/opus" | "audio/webm";
  audioBase64: string;
}

export interface NativeMediaCaptureModule {
  capturePhoto(): Promise<CapturedPhoto>;
  recordVoice15s(bcp47Lang: string): Promise<CapturedVoiceNote>;
}

/**
 * Fail-closed adapter for device camera/mic capture. Never fabricates media if the
 * native `CivicMediaCapture` module is not linked in the current build.
 */
export class MediaCaptureBridge {
  private readonly mod: NativeMediaCaptureModule | undefined;

  constructor(overrideModule?: NativeMediaCaptureModule) {
    this.mod = overrideModule ?? (NativeModules?.CivicMediaCapture as NativeMediaCaptureModule | undefined);
  }

  async capturePhoto(): Promise<CapturedPhoto> {
    if (!this.mod || typeof this.mod.capturePhoto !== "function") {
      throw new Error("Camera module unavailable on this device build.");
    }
    return this.mod.capturePhoto();
  }

  async recordVoice15s(bcp47Lang: string): Promise<CapturedVoiceNote> {
    if (!this.mod || typeof this.mod.recordVoice15s !== "function") {
      throw new Error("Microphone recorder unavailable on this device build.");
    }
    const note = await this.mod.recordVoice15s(bcp47Lang);
    if (note.durationMs <= 0 || note.durationMs > 15_000) {
      throw new Error("Voice recording must be between 1 ms and 15,000 ms.");
    }
    return note;
  }
}
