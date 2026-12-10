import { randomUUID } from 'node:crypto';
import { PrismaPg } from '@prisma/adapter-pg';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { PrismaClient } from '../../../generated/prisma/client.ts';
import { prismaAdapter } from '../../../src/adapters/prisma.ts';
import type { AuthAdapter } from '../../../src/core/types.ts';
import { makeRegisterData } from '../../fixtures/testUsers.ts';

const runRealPostgresTests = process.env.RUN_REAL_POSTGRES_TESTS === 'true';

describe.skipIf(!runRealPostgresTests)('prismaAdapter against PostgreSQL', () => {
    let prisma: PrismaClient;
    let adapter: AuthAdapter;
    const userIds: string[] = [];
    const tokens: string[] = [];

    beforeAll(async () => {
        prisma = new PrismaClient({
            adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL! }),
        });
        await prisma.$connect();
        adapter = prismaAdapter(prisma);
    });

    afterEach(async () => {
        if (tokens.length > 0) {
            await prisma.refreshToken.deleteMany({ where: { token: { in: [...tokens] } } });
            tokens.length = 0;
        }
        if (userIds.length > 0) {
            await prisma.user.deleteMany({ where: { id: { in: [...userIds] } } });
            userIds.length = 0;
        }
    });

    afterAll(async () => {
        await prisma?.$disconnect();
    });

    async function createUser() {
        const data = makeRegisterData();
        const user = await adapter.users.create({
            ...data,
            password: 'hashed-password',
            verifyOTP: 'verify-otp-hash',
            verifyOTPExpire: Date.now() + 60_000,
        });
        userIds.push(user.id);
        return user;
    }

    it('persists users and maintains separate OTP counters', async () => {
        const user = await createUser();

        expect((await adapter.users.findByEmail(user.email))?.id).toBe(user.id);
        expect((await adapter.users.findById(user.id))?.provider).toBe('local');
        expect(await adapter.users.incrementOtpAttempts(user.id, 'verify')).toBe(1);
        expect(await adapter.users.incrementOtpAttempts(user.id, 'verify')).toBe(2);
        expect(await adapter.users.incrementOtpAttempts(user.id, 'reset')).toBe(1);

        const lockUntil = new Date(Date.now() + 60_000);
        await adapter.users.setOtpLock(user.id, 'verify', lockUntil);
        await adapter.users.resetOtpAttempts(user.id, 'verify');

        const updated = (await adapter.users.findById(user.id))!;
        expect(updated.verifyAttempts).toBe(0);
        expect(updated.verifyLockUntil).toBeNull();
        expect(updated.resetAttempts).toBe(1);
        expect(updated.resetLockUntil).toBeNull();
    });

    it('allows exactly one concurrent session revoke to win', async () => {
        const user = await createUser();
        const token = `postgres-race-${randomUUID()}`;
        tokens.push(token);
        await adapter.sessions.create({
            userId: user.id,
            token,
            expiresAt: new Date(Date.now() + 60_000),
        });

        const results = await Promise.all([adapter.sessions.revoke(token), adapter.sessions.revoke(token)]);

        expect(results.sort()).toEqual([false, true]);
    });

    it('revokes only the selected user sessions', async () => {
        const userA = await createUser();
        const userB = await createUser();
        const future = new Date(Date.now() + 60_000);
        const userAToken = `postgres-user-a-${randomUUID()}`;
        const otherUserToken = `postgres-user-b-${randomUUID()}`;
        tokens.push(userAToken, otherUserToken);

        await adapter.sessions.create({ userId: userA.id, token: userAToken, expiresAt: future });
        await adapter.sessions.create({ userId: userB.id, token: otherUserToken, expiresAt: future });
        await adapter.sessions.revokeAllForUser(userA.id);

        expect((await adapter.sessions.findValid(userAToken))?.isRevoked).toBe(true);
        expect((await adapter.sessions.findValid(otherUserToken))?.isRevoked).toBe(false);
    });
});
