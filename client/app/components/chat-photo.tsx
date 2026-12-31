import { useCallback, useEffect, useRef, useState } from 'react';

interface ChatPhotoProps {
  src: string;
  bubbleStyle: string;
}

export function ChatPhoto({ src, bubbleStyle }: ChatPhotoProps) {
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-label="Open photo"
        className={`block max-w-full cursor-zoom-in overflow-hidden rounded-2xl p-1.5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent ${bubbleStyle}`}
        onClick={() => setOpen(true)}
      >
        <img
          src={src}
          alt="ChatPhoto"
          className="max-h-80 w-auto max-w-full rounded-xl object-contain"
        />
      </button>
      {open && <PhotoViewer src={src} onClose={close} />}
    </>
  );
}

type PhotoPoint = { x: number; y: number };
const FIT_PHOTO = { scale: 1, x: 0, y: 0 };
const MAX_PHOTO_ZOOM = 6;

function PhotoViewer({ src, onClose }: { src: string; onClose: () => void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const photoRef = useRef<HTMLImageElement>(null);
  const [view, setView] = useState(FIT_PHOTO);

  // The positions are relative to the center of the viewing area. Move the
  // image point under "from" to "to", keeping the edges inside pan limits.
  const transform = useCallback(
    (factor: number, from?: PhotoPoint, to: PhotoPoint | undefined = from) => {
      const stage = stageRef.current;
      const photo = photoRef.current;
      if (!stage || !photo) return;
      const { clientWidth: width, clientHeight: height } = stage;
      const { offsetWidth, offsetHeight } = photo;
      setView((prev) => {
        const scale = Math.min(MAX_PHOTO_ZOOM, Math.max(1, prev.scale * factor));
        if (scale === 1) return FIT_PHOTO;
        const ratio = scale / prev.scale;
        const limitX = Math.max(0, (offsetWidth * scale - width) / 2);
        const limitY = Math.max(0, (offsetHeight * scale - height) / 2);
        const x = (to?.x ?? 0) + (prev.x - (from?.x ?? 0)) * ratio;
        const y = (to?.y ?? 0) + (prev.y - (from?.y ?? 0)) * ratio;
        return {
          scale,
          x: Math.max(-limitX, Math.min(limitX, x)),
          y: Math.max(-limitY, Math.min(limitY, y)),
        };
      });
    },
    []
  );

  useEffect(() => {
    const dialog = dialogRef.current;
    const stage = stageRef.current;
    const photo = photoRef.current;
    if (!dialog || !stage || !photo) return;
    const trigger = document.activeElement;
    const previousOverflow = document.documentElement.style.overflow;
    document.documentElement.style.overflow = 'hidden';
    dialog.showModal();

    const pointers = new Map<number, PhotoPoint>();
    let backdropTap: PhotoPoint | null = null;
    const point = (event: MouseEvent) => {
      const rect = stage.getBoundingClientRect();
      return {
        x: event.clientX - rect.left - rect.width / 2,
        y: event.clientY - rect.top - rect.height / 2,
      };
    };
    const distance = (a: PhotoPoint, b: PhotoPoint) => Math.hypot(a.x - b.x, a.y - b.y);
    const midpoint = (a: PhotoPoint, b: PhotoPoint) => ({
      x: (a.x + b.x) / 2,
      y: (a.y + b.y) / 2,
    });

    const down = (event: PointerEvent) => {
      if (event.button !== 0 || pointers.size >= 2) return;
      const start = point(event);
      backdropTap = pointers.size === 0 && event.target === stage ? start : null;
      pointers.set(event.pointerId, start);
      stage.setPointerCapture(event.pointerId);
    };

    function move(event: PointerEvent) {
      const before = pointers.get(event.pointerId);
      if (!before) return;
      const after = point(event);
      if (backdropTap && distance(backdropTap, after) < 5) return;
      backdropTap = null;
      pointers.set(event.pointerId, after);
      const other = [...pointers.entries()].find(([id]) => id !== event.pointerId)?.[1];
      if (!other) {
        transform(1, before, after);
        return;
      }
      const factor = Math.max(1, distance(after, other)) / Math.max(1, distance(before, other));
      transform(factor, midpoint(before, other), midpoint(after, other));
    }

    function end(event: PointerEvent) {
      if (!pointers.delete(event.pointerId)) return;
      const start = backdropTap;
      backdropTap = null;
      // Pointer capture sends the release here even if a drag ends over the photo.
      if (
        start &&
        event.type === 'pointerup' &&
        distance(start, point(event)) < 5 &&
        document.elementFromPoint(event.clientX, event.clientY) === stage
      ) {
        onClose();
      }
    }

    function wheel(event: WheelEvent) {
      event.preventDefault();
      const delta = event.deltaY * (event.deltaMode === 0 ? 1 : 16);
      transform(Math.exp(-Math.max(-300, Math.min(300, delta)) * 0.003), point(event));
    }

    // Keep the element exactly as large as the visible photo. Any remaining
    // space belongs to the backdrop, even for narrow portraits and panoramas.
    const fit = () => {
      if (!photo.naturalHeight) return;
      const ratio = photo.naturalWidth / photo.naturalHeight;
      photo.style.width = `${Math.min(stage.clientWidth, stage.clientHeight * ratio)}px`;
      transform(1);
    };
    photo.addEventListener('load', fit);
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(stage);
    stage.addEventListener('pointerdown', down);
    stage.addEventListener('pointermove', move);
    stage.addEventListener('pointerup', end);
    stage.addEventListener('pointercancel', end);
    stage.addEventListener('lostpointercapture', end);
    stage.addEventListener('wheel', wheel, { passive: false });
    return () => {
      observer.disconnect();
      photo.removeEventListener('load', fit);
      stage.removeEventListener('pointerdown', down);
      stage.removeEventListener('pointermove', move);
      stage.removeEventListener('pointerup', end);
      stage.removeEventListener('pointercancel', end);
      stage.removeEventListener('lostpointercapture', end);
      stage.removeEventListener('wheel', wheel);
      dialog.close();
      document.documentElement.style.overflow = previousOverflow;
      if (trigger instanceof HTMLElement && trigger.isConnected) {
        trigger.focus({ preventScroll: true });
      }
    };
  }, [onClose, transform]);

  function handleKey(event: React.KeyboardEvent<HTMLDialogElement>) {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    switch (event.key) {
      case '+':
      case '=':
        transform(1.5);
        break;
      case '-':
        transform(1 / 1.5);
        break;
      case '0':
        setView(FIT_PHOTO);
        break;
      case 'ArrowLeft':
        transform(1, { x: 0, y: 0 }, { x: 60, y: 0 });
        break;
      case 'ArrowRight':
        transform(1, { x: 0, y: 0 }, { x: -60, y: 0 });
        break;
      case 'ArrowUp':
        transform(1, { x: 0, y: 0 }, { x: 0, y: 60 });
        break;
      case 'ArrowDown':
        transform(1, { x: 0, y: 0 }, { x: 0, y: -60 });
        break;
      default:
        return;
    }
    event.preventDefault();
  }

  const control =
    'flex size-11 cursor-pointer items-center justify-center rounded-full bg-black/65 text-2xl leading-none text-white ring-1 ring-white/20 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-white disabled:cursor-default disabled:text-white/40';

  return (
    <dialog
      ref={dialogRef}
      aria-label="Photo viewer"
      className="fixed inset-0 m-0 h-dvh max-h-none w-full max-w-none overflow-hidden border-0 bg-black p-0 backdrop:bg-black"
      onCancel={(event) => event.preventDefault()}
      onKeyDown={handleKey}
    >
      <div ref={stageRef} className="absolute inset-0 touch-none overflow-hidden select-none">
        <img
          ref={photoRef}
          src={src}
          alt="ChatPhoto"
          draggable={false}
          className={`absolute inset-0 m-auto h-auto max-h-full max-w-full ${view.scale > 1 ? 'cursor-grab active:cursor-grabbing' : ''}`}
          style={{ transform: `translate3d(${view.x}px, ${view.y}px, 0) scale(${view.scale})` }}
        />
      </div>
      <button
        type="button"
        aria-label="Close photo"
        className={`absolute top-[max(1rem,env(safe-area-inset-top))] right-[max(1rem,env(safe-area-inset-right))] ${control}`}
        onClick={onClose}
      >
        ×
      </button>
      <div className="absolute bottom-[max(1rem,env(safe-area-inset-bottom))] left-1/2 flex -translate-x-1/2 gap-3 pointer-events-none">
        <button
          type="button"
          className={`pointer-events-auto ${control}`}
          aria-label="Zoom out"
          disabled={view.scale <= 1}
          onClick={() => transform(1 / 1.5)}
        >
          −
        </button>
        <button
          type="button"
          className={`pointer-events-auto ${control}`}
          aria-label="Zoom in"
          disabled={view.scale >= MAX_PHOTO_ZOOM}
          onClick={() => transform(1.5)}
        >
          +
        </button>
      </div>
    </dialog>
  );
}

export function PaperclipIcon() {
  return (
    <svg
      className="size-[18px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="m8 12.5 6.2-6.2a3.2 3.2 0 0 1 4.5 4.5l-8.5 8.5a5 5 0 0 1-7.1-7.1l8.4-8.4" />
    </svg>
  );
}
