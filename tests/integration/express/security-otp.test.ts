import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import userModel from '../../../src/internal/models/userModel.js';
import { hashOTP } from '../../../src/internal/otpService.js';
import { createTestApp } from '../../helpers/testApp.ts';
import { clearDatabase, startMemoryMongo, stopMemoryMongo } from '../../helpers/mongoMemoryServer.ts';
import { resetRateLimiters } from '../../helpers/rateLimit.ts';
import { FIXED_OTP, setResetOtp, setVerifyOtp } from '../../helpers/dbSetup.ts';
import { makeRegisterData } from '../../fixtures/testUsers.ts';

const NEW_PASSWORD = 'N3w!Strong1';

describe('OTP security boundaries', () => {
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

    it('counts verify and reset failures separately', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);
        await setVerifyOtp(data.email);
        await setResetOtp(data.email);

        const verify = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: '000000' });
        const reset = await request(app).post('/api/auth/reset-password').send({
            email: data.email,
            otp: '000000',
            newPassword: NEW_PASSWORD,
        });

        expect(verify.status).toBe(400);
        expect(reset.status).toBe(400);
        const user = await userModel.findOne({ email: data.email });
        if (!user) throw new Error('Test user was not persisted');
        expect(user.verifyAttempts).toBe(1);
        expect(user.resetAttempts).toBe(1);
        expect(user.verifyLockUntil).toBeNull();
        expect(user.resetLockUntil).toBeNull();
    });

    it('locks verification after the fifth wrong code', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);
        await setVerifyOtp(data.email);

        const responses = await Promise.all(
            Array.from({ length: 5 }, () =>
                request(app).post('/api/auth/verify-email').send({ email: data.email, otp: '000000' })
            )
        );

        expect(responses.map((response) => response.status)).toEqual([400, 400, 400, 400, 400]);
        const user = await userModel.findOne({ email: data.email });
        if (!user) throw new Error('Test user was not persisted');
        expect(user.verifyAttempts).toBe(0);
        expect(user.verifyLockUntil?.getTime()).toBeGreaterThan(Date.now());
    });

    it('rejects a consumed verification code and clears an expired code so it cannot be reused', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);
        await setVerifyOtp(data.email);

        const firstUse = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });
        const replay = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });
        expect(firstUse.status).toBe(200);
        expect(replay.status).toBe(400);

        await userModel.findOneAndUpdate(
            { email: data.email },
            { isAccountVerified: false, verifyOTP: hashOTP(FIXED_OTP), verifyOTPExpire: Date.now() - 1000 }
        );
        const expired = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });
        const expiredReplay = await request(app).post('/api/auth/verify-email').send({ email: data.email, otp: FIXED_OTP });
        expect(expired.status).toBe(400);
        expect(expiredReplay.status).toBe(400);
        expect((await userModel.findOne({ email: data.email }))?.verifyOTP).toBeNull();
    });

    it('rejects a consumed password-reset code on replay', async () => {
        const data = makeRegisterData();
        await request(app).post('/api/auth/register').send(data);
        await setResetOtp(data.email);

        const firstUse = await request(app)
            .post('/api/auth/reset-password')
            .send({ email: data.email, otp: FIXED_OTP, newPassword: NEW_PASSWORD });
        const replay = await request(app)
            .post('/api/auth/reset-password')
            .send({ email: data.email, otp: FIXED_OTP, newPassword: NEW_PASSWORD });

        expect(firstUse.status).toBe(200);
        expect(replay.status).toBe(400);
    });
});
