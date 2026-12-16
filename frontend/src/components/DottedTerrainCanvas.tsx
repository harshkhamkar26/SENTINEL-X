import { useEffect, useRef } from "react";

interface DottedTerrainCanvasProps {
  height?: number;
  active?: boolean;
}

/**
 * Lightweight 60fps 3D-projected dotted telemetry wave mesh (zero dependencies)
 * inspired by dark emerald observability & network topology canvases.
 */
export function DottedTerrainCanvas({
  height = 300,
  active = true,
}: DottedTerrainCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let phase = 0;

    const renderFrame = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(320, Math.floor(rect.width));
      const h = height;

      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      // Subtle emerald vignette
      const grad = ctx.createRadialGradient(w * 0.5, h * 0.45, 20, w * 0.5, h * 0.5, w * 0.6);
      grad.addColorStop(0, "rgba(16, 185, 129, 0.14)");
      grad.addColorStop(0.55, "rgba(6, 78, 59, 0.05)");
      grad.addColorStop(1, "rgba(5, 8, 11, 0)");
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, w, h);

      const cols = 42;
      const rows = 20;

      for (let r = 0; r < rows; r++) {
        const depth = r / (rows - 1); // 0 far -> 1 near
        const perspectiveScale = 0.55 + depth * 0.65;
        const baseY = h * (0.28 + depth * 0.62);

        for (let c = 0; c < cols; c++) {
          const u = c / (cols - 1) - 0.5;
          const screenX = w * 0.5 + u * w * 1.15 * perspectiveScale;

          // Undulating harmonic mountain ridges across columns & depth
          const ridge1 = Math.sin(c * 0.28 + phase + r * 0.22) * 26;
          const ridge2 = Math.cos(c * 0.14 - phase * 0.65 + r * 0.35) * 18;
          const peakEnvelope = Math.exp(-Math.pow(u * 2.1, 2));
          const screenY = baseY - (ridge1 + ridge2) * (0.45 + peakEnvelope * 0.85);

          const alpha = 0.12 + depth * 0.48 * (0.5 + 0.5 * peakEnvelope);
          const radius = 0.85 + depth * 1.05;

          ctx.beginPath();
          ctx.arc(screenX, screenY, radius, 0, Math.PI * 2);
          ctx.fillStyle =
            peakEnvelope > 0.55 && r > 6 && r < 14
              ? `rgba(52, 211, 153, ${Math.min(0.75, alpha + 0.15)})`
              : `rgba(16, 185, 129, ${alpha})`;
          ctx.fill();
        }
      }

      if (active) {
        phase += 0.018;
        rafId = requestAnimationFrame(renderFrame);
      }
    };

    renderFrame();
    return () => cancelAnimationFrame(rafId);
  }, [height, active]);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: "absolute",
        inset: 0,
        width: "100%",
        height: "100%",
        pointerEvents: "none",
        display: "block",
      }}
    />
  );
}
