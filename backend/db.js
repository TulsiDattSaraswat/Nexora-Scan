const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true, maxlength: 80 },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 254, index: true },
    passwordHash: { type: String, required: true, select: false },
    tokenVersion: { type: Number, default: 0, select: false },
    role: { type: String, enum: ['user', 'admin'], default: 'user', index: true },
}, { timestamps: true });

const scanSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    scanType: { type: String, enum: ['URL', 'IMAGE'], required: true, index: true },
    target: { type: String, required: true, maxlength: 4096 },
    verdict: { type: String, enum: ['SAFE', 'SUSPICIOUS', 'DANGER', 'UNKNOWN'], required: true, index: true },
    score: { type: Number, required: true, min: 0, max: 100 },
    reasons: { type: [String], default: [] },
    details: { type: [mongoose.Schema.Types.Mixed], default: [] },
    ml: { type: mongoose.Schema.Types.Mixed, default: null },
    threatIntel: { type: mongoose.Schema.Types.Mixed, default: null },
    antivirus: { type: mongoose.Schema.Types.Mixed, default: null },
}, { timestamps: true });

scanSchema.index({ user: 1, createdAt: -1 });
scanSchema.index({ createdAt: -1 });

const User = mongoose.models.User || mongoose.model('User', userSchema);
const Scan = mongoose.models.Scan || mongoose.model('Scan', scanSchema);

async function connectDatabase(uri = process.env.MONGODB_URI) {
    if (!uri) return false;
    if (mongoose.connection.readyState === 1) return true;
    await mongoose.connect(uri, { serverSelectionTimeoutMS: 8000 });
    return true;
}

const databaseReady = () => mongoose.connection.readyState === 1;

module.exports = { mongoose, User, Scan, connectDatabase, databaseReady };
