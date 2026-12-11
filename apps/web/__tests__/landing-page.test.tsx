import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { LandingPage } from '@/components/landing/LandingPage';

describe('MANTLE Cinematic Landing Page', () => {
  test('renders floating navigation, hero copy, CTAs, and section structure cleanly', async () => {
    render(<LandingPage />);

    await waitFor(() => {
      expect(screen.getByText('AI AGENT SECURITY OPERATIONS')).toBeInTheDocument();
    });
    expect(screen.getByText('TRUST EVERY ACTION.')).toBeInTheDocument();
    expect(screen.getByText('VERIFY EVERY OUTCOME.')).toBeInTheDocument();
    expect(
      screen.getByText('Security intelligence for the autonomous AI era.')
    ).toBeInTheDocument();
    expect(
      screen.getAllByText('LOCAL-FIRST · POLICY-ENFORCED · EVIDENCE-BACKED').length
    ).toBeGreaterThanOrEqual(1);

    expect(screen.getByRole('link', { name: /Explore MANTLE/i })).toHaveAttribute(
      'href',
      '#platform'
    );
    const consoleLinks = screen.getAllByRole('link', { name: /Open.*Console/i });
    expect(consoleLinks.length).toBeGreaterThanOrEqual(2);
    consoleLinks.forEach((lnk) => expect(lnk).toHaveAttribute('href', '/console'));

    expect(screen.getByRole('link', { name: 'Platform' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'How It Works' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Security' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Trust Layer' })).toBeInTheDocument();

    expect(screen.getByText('Built Around Independent Enforcement')).toBeInTheDocument();
    expect(
      screen.getByText('Deterministic Oversight From Triage to Proof')
    ).toBeInTheDocument();
    expect(
      screen.getByText('Built to Fail Closed Without Exceptions')
    ).toBeInTheDocument();
    expect(
      screen.getByText('Verifiable Agent Identity & Evidence')
    ).toBeInTheDocument();
  });
});
