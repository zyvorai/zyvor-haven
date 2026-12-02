// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';

export type ToastTone = 'ok' | 'error';
type ToastItem = { id: number; text: string; tone: ToastTone };
type Push = (text: string, tone?: ToastTone) => void;

const ToastContext = createContext<Push>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const next = useRef(1);
  const push = useCallback<Push>((text, tone = 'ok') => {
    const id = next.current++;
    setItems((cur) => [...cur.slice(-2), { id, text, tone }]);
  }, []);
  const dismiss = useCallback((id: number) => setItems((cur) => cur.filter((t) => t.id !== id)), []);
  const value = useMemo(() => push, [push]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="toast-stack">
        {items.map((t) => (
          <ToastView key={t.id} item={t} onDone={dismiss} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

function ToastView({ item, onDone }: { item: ToastItem; onDone: (id: number) => void }) {
  useEffect(() => {
    const t = window.setTimeout(() => onDone(item.id), item.tone === 'error' ? 7000 : 3500);
    return () => window.clearTimeout(t);
  }, [item, onDone]);
  return (
    <div className={`toast-item toast-item--${item.tone}`} role={item.tone === 'error' ? 'alert' : 'status'}>
      <span>{item.text}</span>
      <button type="button" className="toast-close" aria-label="Dismiss" onClick={() => onDone(item.id)}>×</button>
    </div>
  );
}

export function useToast(): Push {
  return useContext(ToastContext);
}
