// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useTheme } from "../context/ThemeContext";

/** Haven mark and wordmark; the wordmark switches to its light variant in dark theme. */
export function HavenLogo({ className = "", alt = "Haven" }: { className?: string; alt?: string }) {
  const { resolved } = useTheme();
  const src = resolved === "dark" ? "/haven-wordmark-dark.svg" : "/haven-wordmark.svg";
  return <img src={src} alt={alt} className={className} />;
}
