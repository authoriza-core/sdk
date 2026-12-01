import { describe, expect, it, vi } from 'vitest';
import { createAuthoriza } from '../src';

const config = { clientId: 'a', redirectUri: 'https://app.example.com/cb' };

describe('profile navigation', () => {
  it('returns the default profile URL', () => {
    const auth = createAuthoriza(config);
    expect(auth.getProfileUrl()).toBe('https://authoriza.ru/profile');
  });

  it('uses the configured uiUrl and removes trailing slashes', () => {
    const auth = createAuthoriza({ ...config, uiUrl: 'https://ui.example.com/base///' });
    expect(auth.getProfileUrl()).toBe('https://ui.example.com/base/profile');
  });

  it('redirects the current page by default', () => {
    const auth = createAuthoriza(config);
    auth.openProfile();
    expect(window.location.assign).toHaveBeenCalledWith('https://authoriza.ru/profile');
  });

  it('opens the profile in a new tab when target is blank', () => {
    const open = vi.spyOn(window, 'open').mockImplementation(() => null);
    const auth = createAuthoriza(config);
    auth.openProfile({ target: 'blank' });
    expect(open).toHaveBeenCalledWith(
      'https://authoriza.ru/profile',
      '_blank',
      'noopener,noreferrer',
    );
  });
});
