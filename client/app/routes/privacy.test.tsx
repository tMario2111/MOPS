// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanup, render } from '../../test/test-utils';
import Privacy, { meta } from './privacy';

vi.mock('react-router', async () => {
  const React = await import('react');
  return {
    Link: (props: { to: string; children: import('react').ReactNode }) =>
      React.createElement('a', { href: props.to }, props.children),
  };
});

describe('Privacy summary', () => {
  let container: HTMLElement | undefined;

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  function text() {
    container = render(<Privacy />).container;
    return container.textContent ?? '';
  }

  it('explains that content is encrypted on the client and stored as ciphertext', () => {
    const content = text();

    expect(content).toContain('encrypted and decrypted in your browser');
    expect(content).toContain('the server stores only encrypted copies it cannot read');
    expect(content).toContain('never sent to the server');
  });

  it('lists the metadata the server can see', () => {
    const content = text();

    for (const item of [
      'Who talks to whom',
      'When each message is sent, who sent it, and how large it is',
      'who is in each one',
      'Who your friends are',
      'Your IP address',
      'who the group admins are',
      'only if you turn that on',
    ]) {
      expect(content).toContain(item);
    }
  });

  it('states plainly that there is no forward secrecy and names the other limits', () => {
    const content = text();

    expect(content).toContain('No forward secrecy.');
    expect(content).toContain('including older ones');
    expect(content).toContain('You trust the server for public keys.');
    expect(content).toContain('delay, drop, or withhold');
  });

  it('does not claim stronger protection than the app provides', () => {
    const content = text().toLowerCase();

    for (const claim of [
      'cannot see anything',
      'no metadata',
      'anonymous',
      'zero-knowledge',
      'forward secrecy is provided',
      'only you and',
    ]) {
      expect(content).not.toContain(claim);
    }
  });

  it('links back to the chats and exposes page metadata', () => {
    text();

    expect(container?.querySelector('a')?.getAttribute('href')).toBe('/chats');
    expect(meta()[0]).toEqual({ title: 'What the server can see' });
  });
});
