import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import userModel from '../../../src/internal/models/userModel.js';
import refreshTokenModel from '../../../src/internal/models/refreshToken.js';
import { createTestApp } from '../../helpers/testApp.ts';
import { clearDatabase, startMemoryMongo, stopMemoryMongo } from '../../helpers/mongoMemoryServer.ts';
import { resetRateLimiters } from '../../helpers/rateLimit.ts';
import { FIXED_OTP, setVerifyOtp } from '../../helpers/dbSetup.ts';
import { makeRegisterData } from '../../fixtures/testUsers.ts';

describe('auth response and logging boundaries', () => {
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

    it('returns the same login response for a known account and an unknown email', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);
        await setVerifyOtp(data.email);
        await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });

        const known = await request(app).post('/api/auth/login').send({ email: data.email, password: 'Wrongpass1!' });
        const unknown = await request(app)
            .post('/api/auth/login')
            .send({ email: 'nobody@example.com', password: 'Wrongpass1!' });

        expect(known.status).toBe(unknown.status);
        expect(known.status).toBe(401);
        expect(known.body).toEqual(unknown.body);
    });

    it('returns the same password-reset response for a known account and an unknown email', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);

        const known = await request(app).post('/api/auth/forgot-password').send({ email: data.email });
        const unknown = await request(app).post('/api/auth/forgot-password').send({ email: 'nobody@example.com' });

        expect(known.status).toBe(unknown.status);
        expect(known.status).toBe(200);
        expect(known.body).toEqual(unknown.body);
    });

    // Expected failure: the security finding was sent privately to the maintainer per SECURITY.md.
    it.fails('does not write sensitive data to non-development logs or response bodies', async () => {
        const data = makeRegisterData();
        const logged: unknown[][] = [];
        const previousNodeEnv = process.env.NODE_ENV;
        vi.stubEnv('NODE_ENV', 'production');
        const logSpy = vi.spyOn(console, 'log').mockImplementation((...values) => {
            logged.push(values);
        });

        let response;
        try {
            response = await request(app).post('/api/auth/register').send(data);
        } finally {
            logSpy.mockRestore();
            vi.unstubAllEnvs();
            if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
            else process.env.NODE_ENV = previousNodeEnv;
        }

        const user = await userModel.findOne({ email: data.email });
        if (!user) throw new Error('Test user was not persisted');
        const session = await refreshTokenModel.findOne({ userId: user.id });
        if (!session || !user.password) throw new Error('Test secrets were not persisted');
        const responseText = JSON.stringify(response!.body);
        const logs = logged.flat().map((value) => String(value)).join('\n');
        const sensitiveLeak = {
            passwordHashInBody: responseText.includes(user.password),
            refreshTokenInBody: responseText.includes(session.token),
            passwordHashInLogs: logs.includes(user.password),
            refreshTokenInLogs: logs.includes(session.token),
            sensitiveCodeInNonDevelopmentLogs: /\b\d{6}\b/.test(logs),
        };

        expect(sensitiveLeak).toEqual({
            passwordHashInBody: false,
            refreshTokenInBody: false,
            passwordHashInLogs: false,
            refreshTokenInLogs: false,
            sensitiveCodeInNonDevelopmentLogs: false,
        });
    });
});
