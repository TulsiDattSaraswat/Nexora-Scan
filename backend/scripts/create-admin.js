require('dotenv').config();
const bcrypt = require('bcryptjs');
const { connectDatabase, mongoose, User } = require('../db');

async function main() {
    const email = String(process.argv[2] || '').trim().toLowerCase();
    const password = process.env.ADMIN_BOOTSTRAP_PASSWORD;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof password !== 'string' || Buffer.byteLength(password) < 10 || Buffer.byteLength(password) > 72)
        throw new Error('Usage: set ADMIN_BOOTSTRAP_PASSWORD (10–72 bytes), then run: npm run admin:create -- admin@example.com');
    if (!process.env.MONGODB_URI) throw new Error('Set MONGODB_URI in backend/.env first.');
    await connectDatabase();
    const passwordHash = await bcrypt.hash(password, 12);
    await User.findOneAndUpdate({ email }, { $set: { passwordHash, role: 'admin' }, $setOnInsert: { name: 'Nexora Admin', email } }, { upsert: true, new: true, runValidators: true });
    console.log('Admin account provisioned.');
}

main().catch(error => { console.error(error.message); process.exitCode = 1; }).finally(() => mongoose.disconnect());
