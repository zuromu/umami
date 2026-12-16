import { afterEach, describe, expect, test, vi } from 'vitest';
import { checkPassword, hasDefaultPassword, hashPassword } from './password';

describe('hashPassword', () => {
  test('returns a bcrypt hash distinct from the plaintext', async () => {
    const hash = await hashPassword('correct horse');

    expect(hash).not.toBe('correct horse');
    expect(hash).toMatch(/^\$2[aby]\$/);
  });

  test('produces different hashes for the same password (random salt)', async () => {
    expect(await hashPassword('same', 4)).not.toBe(await hashPassword('same', 4));
  });

  test('does not block the event loop while hashing', async () => {
    const order: string[] = [];

    const timer = new Promise<void>(resolve =>
      setTimeout(() => {
        order.push('timer');
        resolve();
      }, 0),
    );

    const hashing = hashPassword('correct horse').then(() => order.push('hash'));

    await Promise.all([timer, hashing]);

    expect(order).toEqual(['timer', 'hash']);
  }, 30000);
});

describe('checkPassword', () => {
  test('accepts the correct password', async () => {
    const hash = await hashPassword('correct horse', 4);

    await expect(checkPassword('correct horse', hash)).resolves.toBe(true);
  });

  test('rejects the wrong password', async () => {
    const hash = await hashPassword('correct horse', 4);

    await expect(checkPassword('wrong horse', hash)).resolves.toBe(false);
  });
});

describe('hasDefaultPassword', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  test('recognizes only the unchanged system user from the initial migration', () => {
    vi.stubEnv('CLOUD_MODE', '');

    expect(
      hasDefaultPassword({
        id: '41e2b680-648e-4b09-bcd7-3e2b10c06264',
        password: '$2b$10$BUli0c.muyCW1ErNJc3jL.vFRFtFJWrT8/GcR4A.sUdCznaXiqFXa',
      }),
    ).toBe(true);

    expect(
      hasDefaultPassword({
        id: '41e2b680-648e-4b09-bcd7-3e2b10c06264',
        password: '$2b$10$different-system-user-password-hashxxxxxxxxxxxxxxxxxxxx',
      }),
    ).toBe(false);

    expect(
      hasDefaultPassword({
        id: 'another-user',
        password: '$2b$10$BUli0c.muyCW1ErNJc3jL.vFRFtFJWrT8/GcR4A.sUdCznaXiqFXa',
      }),
    ).toBe(false);
  });

  test('never flags accounts in cloud mode', () => {
    // Cloud accounts are not created by the seed migration; flagging one would lock it out of
    // every API route behind a password dialog that cloud mode does not show.
    vi.stubEnv('CLOUD_MODE', '1');

    expect(
      hasDefaultPassword({
        id: '41e2b680-648e-4b09-bcd7-3e2b10c06264',
        password: '$2b$10$BUli0c.muyCW1ErNJc3jL.vFRFtFJWrT8/GcR4A.sUdCznaXiqFXa',
      }),
    ).toBe(false);
  });
});
