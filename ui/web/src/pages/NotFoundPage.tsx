// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Link } from 'react-router-dom';

export function NotFoundPage() {
  return (
    <main className="notfound-page">
      <p className="hero-eyebrow">Error 404</p>
      <h1 className="hero-title">Page not found</h1>
      <p className="hero-sub">That address does not exist in the Haven console.</p>
      <Link to="/" className="btn btn-primary">
        Back to Haven
      </Link>
    </main>
  );
}
