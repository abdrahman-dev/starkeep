import jwt from 'jsonwebtoken';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { accessCookieOptions, refreshCookieOptions } from '../../../config/cookie.js';
import { createTestApp } from '../../helpers/testApp.ts';
import { clearDatabase, startMemoryMongo, stopMemoryMongo } from '../../helpers/mongoMemoryServer.ts';
import { resetRateLimiters } from '../../helpers/rateLimit.ts';
import { FIXED_OTP, setVerifyOtp } from '../../helpers/dbSetup.ts';
import { makeRegisterData } from '../../fixtures/testUsers.ts';

const cookieValue = (response: { headers: Record<string, unknown> }, name: string): string => {
    const cookies = response.headers['set-cookie'] as unknown as string[];
    const cookie = cookies.find((value) => value.startsWith(`${name}=`));
    if (!cookie) throw new Error(`${name} cookie not found`);
    return cookie.split(';')[0].slice(name.length + 1);
};

describe('auth token and concurrency boundaries', () => {
    let app: ReturnType<typeof createTestApp>;

    beforeAll(async () => {
        await startMemoryMongo();
        app = createTestApp();
    }, 180000);

    afterAll(async () => {
        await stopMemoryMongo();
    });

    beforeEach(async () => {
        await clearDatabase();
        await resetRateLimiters();
    });

    async function registerVerified(data = makeRegisterData()) {
        await request(app).post('/api/auth/register').send(data);
        await setVerifyOtp(data.email);
        const verified = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });
        expect(verified.status).toBe(200);
        return data;
    }

    it('rejects missing, tampered, wrong-secret, expired, and cross-type tokens', async () => {
        const registered = await request(app).post('/api/auth/register').send(makeRegisterData());
        const accessToken = cookieValue(registered, 'accessToken');
        const refreshToken = cookieValue(registered, 'refreshToken');
        const [header, payload, signature] = accessToken.split('.');
        const tampered = `${header}.${payload}.${signature.slice(0, -1)}${signature.endsWith('a') ? 'b' : 'a'}`;
        const wrongSecret = jwt.sign({ userId: 'not-a-real-user' }, 'wrong-access-token-secret');
        const expired = jwt.sign({ userId: 'not-a-real-user' }, process.env.ACCESS_TOKEN_SECRET!, { expiresIn: -1 });

        const missing = await request(app).get('/api/auth/me');
        expect(missing.status).toBe(401);
        expect(missing.body.message).toBe('No access token provided');

        for (const token of [tampered, wrongSecret, refreshToken]) {
            const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
            expect(res.status).toBe(401);
            expect(res.body.success).toBe(false);
        }

        const expiredResponse = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${expired}`);
        expect(expiredResponse.status).toBe(401);
        expect(expiredResponse.body.message).toBe('Access token expired');

        const accessAsRefresh = await request(app).post('/api/auth/refresh').set('Cookie', `refreshToken=${accessToken}`);
        expect(accessAsRefresh.status).toBe(401);
        expect(accessAsRefresh.body.message).toBe('Invalid or expired refresh token');
    });

    it('allows only one parallel refresh and invalidates the rotated session after reuse detection', async () => {
        const data = await registerVerified();
        const login = await request(app).post('/api/auth/login').send({ email: data.email, password: data.password });
        expect(login.status).toBe(200);
        const oldCookie = `refreshToken=${cookieValue(login, 'refreshToken')}`;

        const responses = await Promise.all([
            request(app).post('/api/auth/refresh').set('Cookie', oldCookie),
            request(app).post('/api/auth/refresh').set('Cookie', oldCookie),
        ]);

        expect(responses.map((response) => response.status).sort()).toEqual([200, 401]);
        const winner = responses.find((response) => response.status === 200)!;
        const freshCookie = `refreshToken=${cookieValue(winner, 'refreshToken')}`;
        const reuseAfterRace = await request(app).post('/api/auth/refresh').set('Cookie', freshCookie);

        expect(reuseAfterRace.status).toBe(401);
        expect(reuseAfterRace.body.message).toBe('Session invalidated due to suspicious activity, please login again');
    });

    it('does not let parallel wrong-password requests exceed the login limit', async () => {
        const data = await registerVerified();
        const responses = await Promise.all(
            Array.from({ length: 20 }, () =>
                request(app).post('/api/auth/login').send({ email: data.email, password: 'Wrongpass1!' })
            )
        );

        expect(responses.filter((response) => response.status === 401)).toHaveLength(5);
        expect(responses.filter((response) => response.status === 429)).toHaveLength(15);
        expect(responses.every((response) => [401, 429].includes(response.status))).toBe(true);
    });

    it('sets all auth cookie flags and clears both cookies on logout', async () => {
        expect(accessCookieOptions).toMatchObject({ httpOnly: true, secure: false, sameSite: 'strict', maxAge: 900_000 });
        expect(refreshCookieOptions).toMatchObject({ httpOnly: true, secure: false, sameSite: 'strict', maxAge: 604_800_000 });

        const registered = await request(app).post('/api/auth/register').send(makeRegisterData());
        const cookies = registered.headers['set-cookie'] as unknown as string[];
        for (const [name, maxAge] of [['accessToken', 900], ['refreshToken', 604800]] as const) {
            const cookie = cookies.find((value) => value.startsWith(`${name}=`))!;
            expect(cookie).toMatch(/httponly/i);
            expect(cookie).toMatch(/samesite=strict/i);
            expect(cookie).toMatch(/path=\//i);
            expect(cookie).toMatch(new RegExp(`max-age=${maxAge}`, 'i'));
            expect(cookie).not.toMatch(/; secure(?:;|$)/i);
        }

        const logout = await request(app).post('/api/auth/logout').set('Cookie', `refreshToken=${cookieValue(registered, 'refreshToken')}`);
        expect(logout.status).toBe(200);
        const cleared = logout.headers['set-cookie'] as unknown as string[];
        expect(cleared.some((value) => value.startsWith('accessToken=;'))).toBe(true);
        expect(cleared.some((value) => value.startsWith('refreshToken=;'))).toBe(true);
    });

    it('sets Secure on auth cookie options in production', async () => {
        const previousNodeEnv = process.env.NODE_ENV;
        vi.stubEnv('NODE_ENV', 'production');
        vi.resetModules();
        try {
            const productionCookies = await import('../../../config/cookie.js');
            expect(productionCookies.accessCookieOptions.secure).toBe(true);
            expect(productionCookies.refreshCookieOptions.secure).toBe(true);
        } finally {
            vi.unstubAllEnvs();
            process.env.NODE_ENV = previousNodeEnv;
            vi.resetModules();
        }
    });
});
