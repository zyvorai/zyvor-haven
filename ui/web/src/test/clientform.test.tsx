// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ClientForm } from '../components/ClientForm';
import { validateLogoFile } from '../lib/format';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('validateLogoFile', () => {
  it('accepts the four image types up to 64 KB', () => {
    for (const type of ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml']) {
      expect(validateLogoFile({ type, size: 1000 })).toBe('');
    }
    expect(validateLogoFile({ type: 'image/png', size: 64 * 1024 })).toBe('');
  });
  it('refuses other types, empty files and files over 64 KB', () => {
    expect(validateLogoFile({ type: 'image/gif', size: 10 })).toMatch(/PNG, JPEG, WebP or SVG/);
    expect(validateLogoFile({ type: 'text/html', size: 10 })).not.toBe('');
    expect(validateLogoFile({ type: 'image/png', size: 64 * 1024 + 1 })).toMatch(/64 KB/);
    expect(validateLogoFile({ type: 'image/png', size: 0 })).not.toBe('');
  });
});

describe('ClientForm logo', () => {
  it('previews the initial tile until a logo is chosen, then sends the logo as a data URI', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<ClientForm onSubmit={onSubmit} onCancel={() => {}} />);
    fireEvent.change(screen.getByLabelText('Client ID'), { target: { value: 'kryton' } });
    expect(screen.getByLabelText(/initial tile/).textContent).toBe('K');

    const file = new File(['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8"/></svg>'], 'mark.svg', { type: 'image/svg+xml' });
    fireEvent.change(screen.getByLabelText('Logo (optional)'), { target: { files: [file] } });
    const img = (await screen.findByAltText('Preview of the logo')) as HTMLImageElement;
    expect(img.src.startsWith('data:image/svg+xml;base64,')).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0].logo).toBe(img.src);
  });

  it('refuses a wrong file type with a message and sends no logo', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<ClientForm onSubmit={onSubmit} onCancel={() => {}} />);
    fireEvent.change(screen.getByLabelText('Client ID'), { target: { value: 'app' } });
    const file = new File(['GIF89a'], 'a.gif', { type: 'image/gif' });
    fireEvent.change(screen.getByLabelText('Logo (optional)'), { target: { files: [file] } });
    expect(await screen.findByText(/PNG, JPEG, WebP or SVG image/)).toBeTruthy();
    expect(screen.queryByAltText('Preview of the logo')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect('logo' in onSubmit.mock.calls[0][0]).toBe(false);
  });
});
