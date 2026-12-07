const PDFDocument = require('pdfkit');
const mongoose = require('mongoose');
const { Scan, User } = require('./db');
const { requireAuth, requireAdmin, publicUser } = require('./auth');

function scanOwnershipFilter(scanId, userId) { return { _id: scanId, user: userId }; }

async function saveScan(user, scanType, target, result) {
    if (!user) return null;
    try {
        return await Scan.create({
            user: user._id, scanType, target: String(target).slice(0, 4096),
            verdict: result.verdict, score: result.score,
            reasons: (result.reasons || []).slice(0, 100), details: (result.details || []).slice(0, 100),
            ml: result.ml || null, threatIntel: result.threatIntel || null,
            antivirus: result.antivirus || null,
        });
    } catch (error) {
        console.error(`[history] Could not save scan (${error.name || 'Error'}).`);
        return null;
    }
}

function recordJSON(scan) {
    return {
        id: String(scan._id), type: scan.scanType, target: scan.target,
        verdict: scan.verdict, score: scan.score, reasons: scan.reasons,
        details: scan.details, ml: scan.ml, threatIntel: scan.threatIntel, antivirus: scan.antivirus || null,
        date: scan.createdAt,
    };
}

function mountFeatureRoutes(app, models = {}) {
    const ScanModel = models.Scan || Scan;
    const UserModel = models.User || User;
    app.get('/api/scans', requireAuth, async (req, res, next) => {
        try {
            const rawLimit = Number.parseInt(req.query.limit, 10);
            const limit = Math.max(1, Math.min(rawLimit || 50, 100));
            const filter = { user: req.user._id };
            if (req.query.before) {
                if (!mongoose.isValidObjectId(req.query.before)) return res.status(400).json({ error: 'Invalid scan cursor.' });
                filter._id = { $lt: new mongoose.Types.ObjectId(req.query.before) };
            }
            const page = await ScanModel.find(filter).sort({ _id: -1 }).limit(limit + 1).lean();
            const hasMore = page.length > limit;
            const scans = hasMore ? page.slice(0, limit) : page;
            res.json({ scans: scans.map(scan => ({ ...recordJSON(scan), target: scan.scanType === 'URL' ? scan.target : '[image file]' })), nextCursor: hasMore ? String(scans[scans.length - 1]._id) : null });
        } catch (error) { next(error); }
    });

    app.delete('/api/scans/:id', requireAuth, async (req, res, next) => {
        if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid scan ID.' });
        try {
            const deleted = await ScanModel.findOneAndDelete(scanOwnershipFilter(req.params.id, req.user._id));
            if (!deleted) return res.status(404).json({ error: 'Scan report not found.' });
            res.json({ deleted: true });
        } catch (error) { next(error); }
    });

    app.get('/api/analytics', requireAuth, async (req, res, next) => {
        try {
            const since = new Date(Date.now() - 29 * 24 * 60 * 60 * 1000);
            const match = { user: req.user._id };
            const [total, verdicts, types, daily] = await Promise.all([
                ScanModel.countDocuments(match),
                ScanModel.aggregate([{ $match: match }, { $group: { _id: '$verdict', count: { $sum: 1 } } }]),
                ScanModel.aggregate([{ $match: match }, { $group: { _id: '$scanType', count: { $sum: 1 } } }]),
                ScanModel.aggregate([
                    { $match: { ...match, createdAt: { $gte: since } } },
                    { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt', timezone: 'UTC' } }, scans: { $sum: 1 }, threats: { $sum: { $cond: [{ $eq: ['$verdict', 'DANGER'] }, 1, 0] } } } },
                    { $sort: { _id: 1 } },
                ]),
            ]);
            res.json({ total, verdicts: Object.fromEntries(verdicts.map(row => [row._id, row.count])), types: Object.fromEntries(types.map(row => [row._id, row.count])), daily });
        } catch (error) { next(error); }
    });

    app.get('/api/scans/:id/report.pdf', requireAuth, async (req, res, next) => {
        if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid scan ID.' });
        try {
            const scan = await ScanModel.findOne(scanOwnershipFilter(req.params.id, req.user._id)).lean();
            if (!scan) return res.status(404).json({ error: 'Scan report not found.' });
            res.setHeader('Content-Type', 'application/pdf');
            res.setHeader('Content-Disposition', `attachment; filename="nexora-report-${scan._id}.pdf"`);
            res.setHeader('Cache-Control', 'private, no-store');
            const pdf = new PDFDocument({ margin: 48, size: 'A4', info: { Title: 'Nexora Threat Report', Author: 'Nexora' } });
            pdf.on('error', next);
            pdf.pipe(res);
            pdf.fontSize(22).fillColor('#172554').text('Nexora Threat Analysis Report');
            pdf.moveDown(0.6).fontSize(10).fillColor('#475569').text(`Generated: ${new Date().toISOString()}`);
            const verdictColor = scan.verdict === 'DANGER' ? '#b91c1c' : scan.verdict === 'SUSPICIOUS' ? '#b45309' : '#166534';
            pdf.moveDown().fontSize(14).fillColor(verdictColor).text(`Verdict: ${scan.verdict}  |  Score: ${scan.score}/100`);
            pdf.moveDown().fontSize(11).fillColor('#111827').text(`Type: ${scan.scanType}`).text(`Target: ${scan.scanType === 'URL' ? scan.target : '[image file]'}`).text(`Scanned: ${scan.createdAt.toISOString()}`);
            if (scan.ml?.probability !== undefined) pdf.moveDown().text(`ML phishing probability: ${Math.round(scan.ml.probability * 100)}%`);
            if (scan.ml?.modelVersion) pdf.text(`ML model version: ${scan.ml.modelVersion}`);
            if (scan.threatIntel) pdf.moveDown().text(`External reputation: ${scan.threatIntel.status}${scan.threatIntel.matched ? ` (${(scan.threatIntel.threatTypes || []).join(', ')})` : ''}`);
            if (scan.scanType === 'IMAGE') pdf.moveDown().text(`Antivirus engine: ${scan.antivirus?.engine || 'ClamAV'}; status: ${scan.antivirus?.status || 'not recorded'}; version: ${scan.antivirus?.engineVersion || 'unknown'}; signature database: ${scan.antivirus?.signatureVersion || 'unknown'}`);
            pdf.moveDown().fontSize(9).fillColor('#475569').text(`Report ID: ${scan._id}`).text(`Scan ID: ${scan._id}`);
            pdf.moveDown().fontSize(15).fillColor('#172554').text('Detection details');
            (scan.details || []).forEach(item => pdf.moveDown(0.35).fontSize(10).fillColor('#111827').text(`• ${item.severity || 'info'}: ${item.label || String(item)}`, { width: 500 }));
            pdf.moveDown().fontSize(15).fillColor('#172554').text('Reasons');
            (scan.reasons || []).forEach(reason => pdf.moveDown(0.3).fontSize(10).fillColor('#111827').text(`• ${reason}`, { width: 500 }));
            pdf.moveDown().fontSize(9).fillColor('#64748b').text('Automated heuristic and machine-learning analysis can miss threats or produce false alarms. Verify links and files independently.');
            pdf.end();
        } catch (error) { next(error); }
    });

    app.get('/api/admin/overview', requireAuth, requireAdmin, async (req, res, next) => {
        try {
            const [users, scans, threats, recent] = await Promise.all([
                UserModel.countDocuments(), ScanModel.countDocuments(), ScanModel.countDocuments({ verdict: 'DANGER' }),
                ScanModel.find().sort({ createdAt: -1 }).limit(20).populate('user', 'name email').lean(),
            ]);
            res.json({ users, scans, threats, recent: recent.map(item => ({ ...recordJSON(item), user: item.user ? { name: item.user.name, email: item.user.email } : null })) });
        } catch (error) { next(error); }
    });

    app.get('/api/admin/users', requireAuth, requireAdmin, async (req, res, next) => {
        try {
            const users = await UserModel.find().sort({ createdAt: -1 }).limit(200).lean();
            const counts = await ScanModel.aggregate([{ $group: { _id: '$user', count: { $sum: 1 } } }]);
            const byUser = new Map(counts.map(row => [String(row._id), row.count]));
            res.json({ users: users.map(user => ({ id: String(user._id), name: user.name, email: user.email, role: user.role, createdAt: user.createdAt, scanCount: byUser.get(String(user._id)) || 0 })) });
        } catch (error) { next(error); }
    });

    app.patch('/api/admin/users/:id/role', requireAuth, requireAdmin, async (req, res, next) => {
        const { role } = req.body || {};
        if (!mongoose.isValidObjectId(req.params.id) || !['user', 'admin'].includes(role)) return res.status(400).json({ error: 'Provide a valid user ID and role.' });
        if (String(req.user._id) === req.params.id && role !== 'admin') return res.status(400).json({ error: 'You cannot remove your own admin role.' });
        try {
            const user = await UserModel.findByIdAndUpdate(req.params.id, { role }, { new: true, runValidators: true });
            if (!user) return res.status(404).json({ error: 'User not found.' });
            res.json({ user: publicUser(user) });
        } catch (error) { next(error); }
    });
}

module.exports = { saveScan, recordJSON, scanOwnershipFilter, mountFeatureRoutes };
