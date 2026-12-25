import React, { useRef, useState } from 'react';
import jsQR from 'jsqr';
import QRCode from 'qrcode';
import { Play, QrCode, RotateCcw, Upload } from 'lucide-react';

interface QrQuishingModuleProps {
  decodedText: string;
  onDecodedTextChange: (val: string) => void;
  onAnalyze: () => void;
  onClear: () => void;
  isScanning: boolean;
}

export const QrQuishingModule: React.FC<QrQuishingModuleProps> = ({
  decodedText,
  onDecodedTextChange,
  onAnalyze,
  onClear,
  isScanning,
}) => {
  const qrFileRef = useRef<HTMLInputElement | null>(null);
  const [qrPreviewDataUrl, setQrPreviewDataUrl] = useState<string | null>(null);
  const [qrStatus, setQrStatus] = useState<string>('');

  const decodeQrFromDataUrl = (dataUrl: string) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        setQrStatus('Canvas 2D context unavailable.');
        return;
      }
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height);
      if (code?.data) {
        setQrStatus(`Decoded ${code.data.length} chars safely (auto-navigation blocked).`);
        onDecodedTextChange(code.data);
      } else {
        setQrStatus('No QR code detected in image. Try a clearer crop or higher contrast.');
      }
    };
    img.src = dataUrl;
  };

  const handleQrImageUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === 'string' ? reader.result : '';
      if (!dataUrl) return;
      setQrPreviewDataUrl(dataUrl);
      decodeQrFromDataUrl(dataUrl);
    };
    reader.readAsDataURL(file);
    event.target.value = '';
  };

  const handleQrPaste = (event: React.ClipboardEvent<HTMLDivElement>) => {
    const items = event.clipboardData?.items;
    if (!items) return;
    for (const item of Array.from(items)) {
      if (item.type.startsWith('image/')) {
        const blob = item.getAsFile();
        if (!blob) continue;
        const reader = new FileReader();
        reader.onload = () => {
          const dataUrl = typeof reader.result === 'string' ? reader.result : '';
          if (dataUrl) {
            setQrPreviewDataUrl(dataUrl);
            decodeQrFromDataUrl(dataUrl);
          }
        };
        reader.readAsDataURL(blob);
        break;
      }
    }
  };

  const handleGenerateSampleQr = async () => {
    const sampleUrl = 'https://login.microsoft-auth-checkpoint.tk/mfa/verify-qr?urgent=1';
    try {
      const dataUrl = await QRCode.toDataURL(sampleUrl, {
        width: 220,
        margin: 2,
        color: { dark: '#070b12', light: '#f1f5f9' },
      });
      setQrPreviewDataUrl(dataUrl);
      decodeQrFromDataUrl(dataUrl);
    } catch {
      setQrStatus('Failed to generate sample QR image.');
    }
  };

  return (
    <section className="hx-card min-w-0 flex flex-col rounded-2xl overflow-hidden">
      <div className="border-b border-[var(--hx-border)] px-4 py-3.5 sm:px-5 sm:py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]">
            <QrCode className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <h2 className="hx-fluid-heading font-bold text-[var(--hx-text)]">
              QR Code (Quishing) Lab
            </h2>
            <p className="text-xs text-[var(--hx-muted)]">
              Safely decode QR code screenshots offline before ever scanning with a phone
            </p>
          </div>
        </div>
      </div>

      <div className="flex flex-col gap-4 p-4 sm:p-5">
        <div
          onPaste={handleQrPaste}
          tabIndex={0}
          className="hx-inset rounded-xl border-dashed p-4 text-center focus:border-[var(--hx-accent)] focus:outline-none"
        >
          <p className="text-xs font-semibold text-[var(--hx-text)]">
            Upload or Paste (Ctrl+V) a QR Image
          </p>
          <p className="mt-1 text-[11px] text-[var(--hx-muted)]">
            Images are decoded locally in browser memory using jsQR
          </p>

          <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
            <input
              ref={qrFileRef}
              type="file"
              accept="image/*"
              onChange={handleQrImageUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => qrFileRef.current?.click()}
              className="hx-panel inline-flex min-h-[44px] sm:min-h-[36px] items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <Upload className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
              <span>Upload QR Image</span>
            </button>
            <button
              type="button"
              onClick={handleGenerateSampleQr}
              className="inline-flex min-h-[44px] sm:min-h-[36px] items-center justify-center gap-1.5 rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] px-3.5 py-2 text-xs font-semibold text-[var(--hx-accent)] cursor-pointer"
            >
              <QrCode className="h-3.5 w-3.5" />
              <span>Test Sample Quishing QR</span>
            </button>
          </div>

          {(qrPreviewDataUrl || qrStatus) && (
            <div className="hx-card mt-4 flex items-center gap-3 rounded-xl p-3 text-left">
              {qrPreviewDataUrl && (
                <img
                  src={qrPreviewDataUrl}
                  alt="QR preview"
                  className="h-16 w-16 shrink-0 rounded border border-[var(--hx-border)] bg-white object-contain p-1"
                />
              )}
              <div className="min-w-0 flex-1 text-xs">
                <p className="font-mono text-[11px] text-[var(--hx-accent)]">{qrStatus}</p>
                <p className="mt-0.5 text-[11px] text-[var(--hx-muted)]">
                  Decoded payload is loaded below and inspected without opening links.
                </p>
              </div>
            </div>
          )}
        </div>

        <div>
          <label
            htmlFor="qr-payload-input"
            className="mb-1.5 block text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]"
          >
            Decoded QR Payload
          </label>
          <input
            id="qr-payload-input"
            type="text"
            inputMode="url"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={decodedText}
            onChange={(e) => onDecodedTextChange(e.target.value)}
            placeholder="Decoded QR URL or text appears here..."
            className="hx-inset min-h-[46px] w-full rounded-xl px-3.5 py-2.5 font-mono text-base sm:text-sm text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button
            type="button"
            onClick={() => {
              setQrPreviewDataUrl(null);
              setQrStatus('');
              onClear();
            }}
            className="hx-panel inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-[var(--hx-muted)] hover:text-[var(--hx-text)] cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Clear</span>
          </button>

          <button
            type="button"
            onClick={onAnalyze}
            disabled={!decodedText.trim() || isScanning}
            className="inline-flex min-h-[44px] flex-1 sm:flex-initial items-center justify-center gap-2 rounded-xl px-5 py-2.5 text-xs font-bold uppercase tracking-wider transition-opacity disabled:opacity-45 cursor-pointer"
            style={{
              backgroundColor: 'var(--hx-accent)',
              color: 'var(--hx-accent-contrast)',
            }}
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            <span>{isScanning ? 'Scanning...' : 'Analyze QR Payload'}</span>
          </button>
        </div>
      </div>
    </section>
  );
};
