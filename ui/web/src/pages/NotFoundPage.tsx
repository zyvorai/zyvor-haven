// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Link } from 'react-router-dom';
import { Art } from '../components/graphics/Art';

export function NotFoundPage() {
  return (
    <main className="notfound-page">
      <Art name="lost" size={200} />
      <p className="hero-eyebrow">Error 404</p>
      <h1 className="hero-title">Page not found</h1>
      <p className="hero-sub">That address does not exist in the Haven console.</p>
      <div className="notfound-actions">
        <Link to="/" className="btn btn-primary">
          Back to Haven
        </Link>
        <Link to="/realms" className="btn btn-ghost">
          Open Realm Studio
        </Link>
      </div>
    </main>
  );
}
