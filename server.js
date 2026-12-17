/**
 * RansomSafe - Hybrid Ransomware Protection & Recovery Solution
 * Monolithic Express.js Server
 */

const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

// Data directory setup
const DATA_DIR = path.join(__dirname, 'data');
const BACKUP_DIR = path.join(__dirname, 'backups');
const LOGS_DIR = path.join(__dirname, 'logs');
const AGENT_DIR = path.join(__dirname, 'agent');

for (const dir of [DATA_DIR, BACKUP_DIR, LOGS_DIR, AGENT_DIR]) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

// Data files
const FILES_DB = path.join(DATA_DIR, 'files.json');
const ALERTS_DB = path.join(DATA_DIR, 'alerts.json');
const BACKUPS_DB = path.join(DATA_DIR, 'backups.json');
const POLICIES_DB = path.join(DATA_DIR, 'policies.json');
const INCIDENTS_DB = path.join(DATA_DIR, 'incidents.json');

function initJsonFile(filePath, defaultData) {
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, JSON.stringify(defaultData, null, 2));
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJsonFile(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

const filesData = initJsonFile(FILES_DB, {
  monitored: [
    { id: 'f1', name: 'document.pdf', path: '/Users/Documents/document.pdf', size: 245760, hash: '', lastModified: new Date().toISOString(), status: 'safe', type: 'application/pdf' },
    { id: 'f2', name: 'budget.xlsx', path: '/Users/Documents/budget.xlsx', size: 102400, hash: '', lastModified: new Date().toISOString(), status: 'safe', type: 'application/vnd.ms-excel' },
    { id: 'f3', name: 'photo.jpg', path: '/Users/Pictures/photo.jpg', size: 3145728, hash: '', lastModified: new Date().toISOString(), status: 'safe', type: 'image/jpeg' },
    { id: 'f4', name: 'contract.docx', path: '/Users/Documents/contract.docx', size: 65536, hash: '', lastModified: new Date().toISOString(), status: 'safe', type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' },
    { id: 'f5', name: 'database.sql', path: '/Users/Documents/database.sql', size: 524288, hash: '', lastModified: new Date().toISOString(), status: 'safe', type: 'application/sql' }
  ]
});

const alertsData = initJsonFile(ALERTS_DB, []);
const backupsData = initJsonFile(BACKUPS_DB, []);
const policiesData = initJsonFile(POLICIES_DB, {
  realTimeMonitoring: true,
  behaviourDetection: true,
  autoBackup: true,
  autoRecovery: false,
  bulkModificationThreshold: 10,
  alertEmail: 'admin@ransomsafe.local',
  protectedExtensions: ['.pdf', '.docx', '.xlsx', '.jpg', '.png', '.sql', '.zip', '.rar']
});

const incidentsData = initJsonFile(INCIDENTS_DB, []);
const USERS_DB = path.join(DATA_DIR, 'users.json');
const usersData = initJsonFile(USERS_DB, {
  users: [
    { id: 'u1', username: 'admin', email: 'admin@ransomsafe.local', password: 'dd4cf4b17704a007f58e76489ddcecf73a6b1c26bd2471b16dc87a50012877c3', role: 'admin', createdAt: new Date().toISOString() }
  ]
});
const sessions = {};

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function hashPassword(password) {
  return crypto.createHash('sha256').update(password + 'ransomsafe_salt').digest('hex');
}
function authenticateToken(req, res, next) {
  const token = req.headers['authorization'] || req.query.token;
  if (!token) { return res.status(401).json({ error: 'Authentication required' }); }
  const userId = sessions[token];
  if (!userId) { return res.status(401).json({ error: 'Invalid or expired session' }); }
  req.user = usersData.users.find(u => u.id === userId);
  next();
}

function computeSha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function computeFileHash(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const buf = fs.readFileSync(filePath);
  return computeSha256(buf);
}

app.use(cors());
app.use(morgan('dev'));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
// Desktop Agent Module
class RansomSafeAgent {
  constructor() {
    this.isRunning = false;
    this.watcher = null;
    this.modificationCount = 0;
    this.modificationWindowStart = Date.now();
    this.WINDOW_MS = 60000;
    this.BULK_THRESHOLD = policiesData.behaviourDetection ? policiesData.bulkModificationThreshold : 999999;
  }
  start() {
    if (this.isRunning) return;
    this.isRunning = true;
    this.modificationCount = 0;
    this.modificationWindowStart = Date.now();
    console.log('[RansomSafe Agent] Started file system monitoring');
    this.initialHashScan();
  }
  stop() {
    this.isRunning = false;
    if (this.watcher) { this.watcher.close(); this.watcher = null; }
    console.log('[RansomSafe Agent] Stopped');
  }
  initialHashScan() {
    filesData.monitored.forEach(file => {
      file.hash = computeFileHash(file.path) || crypto.randomBytes(16).toString('hex');
      file.status = 'safe';
      file.lastScan = new Date().toISOString();
    });
    writeJsonFile(FILES_DB, filesData);
    console.log('[RansomSafe Agent] Initial hash scan complete');
  }
  checkFile(filePath, eventType) {
    if (!this.isRunning) return null;
    const fileEntry = filesData.monitored.find(f => f.path === filePath);
    if (!fileEntry) return null;
    const newHash = computeFileHash(filePath);
    const oldHash = fileEntry.hash;
    if (newHash && oldHash && newHash !== oldHash) {
      const modification = {
        id: uuidv4(), fileId: fileEntry.id, fileName: fileEntry.name, filePath,
        oldHash, newHash, eventType, timestamp: new Date().toISOString(), severity: 'medium'
      };
      fileEntry.hash = newHash;
      fileEntry.lastModified = new Date().toISOString();
      fileEntry.status = 'modified';
      writeJsonFile(FILES_DB, filesData);
      this.modificationCount++;
      const now = Date.now();
      if (now - this.modificationWindowStart > this.WINDOW_MS) {
        this.modificationCount = 1;
        this.modificationWindowStart = now;
      }
      if (this.modificationCount === this.BULK_THRESHOLD) {
        modification.severity = 'critical';
        this.triggerBulkModificationAlert(modification);
      } else {
        this.createAlert('File Modified', `File "${fileEntry.name}" was modified (${eventType})`, 'medium', modification.id);
      }
      if (policiesData.autoBackup) { this.createBackup(fileEntry); }
      return modification;
    }
    return null;
  }
  triggerBulkModificationAlert(modification) {
    const alert = {
      id: uuidv4(), type: 'BULK_MODIFICATION',
      title: 'Suspicious Bulk File Modification Detected',
      message: `Multiple files modified rapidly. Possible ransomware activity. First detected on "${modification.fileName}".`,
      severity: 'critical', status: 'active', timestamp: new Date().toISOString(),
      fileId: modification.fileId, fileName: modification.fileName
    };
    alertsData.unshift(alert);
    writeJsonFile(ALERTS_DB, alertsData);
    const incident = {
      id: uuidv4(), title: 'Potential Ransomware Attack',
      description: 'Bulk file modification pattern detected across monitored directories.',
      severity: 'critical', status: 'investigating', createdAt: new Date().toISOString(),
      resolvedAt: null, affectedFiles: [modification.fileId], actions: []
    };
    incidentsData.unshift(incident);
    writeJsonFile(INCIDENTS_DB, incidentsData);
    if (policiesData.autoRecovery) { this.attemptAutoRecovery(incident.id); }
    console.log('[RansomSafe Agent] CRITICAL: Bulk modification alert triggered!');
  }
  createAlert(title, message, severity, relatedFileId) {
    const alert = {
      id: uuidv4(), type: 'FILE_MODIFICATION', title, message, severity,
      status: 'active', timestamp: new Date().toISOString(), fileId: relatedFileId
    };
    alertsData.unshift(alert);
    writeJsonFile(ALERTS_DB, alertsData);
    return alert;
  }
  createBackup(fileEntry) {
    const backupId = uuidv4();
    const backup = {
      id: backupId, fileId: fileEntry.id, fileName: fileEntry.name, filePath: fileEntry.path,
      hash: fileEntry.hash, size: fileEntry.size, createdAt: new Date().toISOString(),
      version: 1, status: 'completed',
      storagePath: path.join(BACKUP_DIR, `${backupId}_${fileEntry.name}`)
    };
    if (fs.existsSync(fileEntry.path)) {
      fs.copyFileSync(fileEntry.path, backup.storagePath);
    } else {
      const content = `Protected backup for ${fileEntry.name}\nSHA-256: ${fileEntry.hash}\nCreated: ${backup.createdAt}\n`;
      fs.writeFileSync(backup.storagePath, content);
      backup.size = Buffer.byteLength(content);
    }
    backupsData.unshift(backup);
    writeJsonFile(BACKUPS_DB, backupsData);
    return backup;
  }
  attemptAutoRecovery(incidentId) {
    const incident = incidentsData.find(i => i.id === incidentId);
    if (!incident) return;
    incident.status = 'recovering';
    incident.actions.push({ action: 'auto_recovery_initiated', timestamp: new Date().toISOString(), details: 'Automated recovery initiated from trusted backups' });
    incident.affectedFiles.forEach(fileId => {
      const fileEntry = filesData.monitored.find(f => f.id === fileId);
      if (!fileEntry) return;
      const backup = backupsData.find(b => b.fileId === fileId);
      if (backup) {
        incident.actions.push({ action: 'file_restored', fileId, fileName: fileEntry.name, timestamp: new Date().toISOString(), details: `Restored "${fileEntry.name}" from backup ${backup.id}` });
        fileEntry.status = 'restored';
        fileEntry.hash = backup.hash;
      }
    });
    incident.status = 'recovered';
    incident.resolvedAt = new Date().toISOString();
    writeJsonFile(INCIDENTS_DB, incidentsData);
    writeJsonFile(FILES_DB, filesData);
    console.log(`[RansomSafe Agent] Auto-recovery completed for incident ${incidentId}`);
  }
  getStatus() {
    return {
      running: this.isRunning,
      monitoredFiles: filesData.monitored.length,
      modificationCount: this.modificationCount,
      lastScan: filesData.monitored.length > 0 ? filesData.monitored[0].lastScan : null
    };
  }

  // Simulate a file modification directly in the data store (demo mode)
  simulateFileChange(fileEntry, eventType) {
    const oldHash = fileEntry.hash;
    const newHash = crypto.randomBytes(32).toString('hex');

    const modification = {
      id: uuidv4(), fileId: fileEntry.id, fileName: fileEntry.name, filePath: fileEntry.path,
      oldHash, newHash, eventType, timestamp: new Date().toISOString(), severity: 'medium'
    };

    fileEntry.hash = newHash;
    fileEntry.lastModified = new Date().toISOString();
    fileEntry.status = 'modified';
    writeJsonFile(FILES_DB, filesData);

    this.modificationCount++;
    const now = Date.now();
    if (now - this.modificationWindowStart > this.WINDOW_MS) {
      this.modificationCount = 1;
      this.modificationWindowStart = now;
    }

    if (this.modificationCount >= this.BULK_THRESHOLD) {
      modification.severity = 'critical';
      this.triggerBulkModificationAlert(modification);
    } else {
      this.createAlert('File Modified', `File "${fileEntry.name}" was modified (${eventType})`, 'medium', modification.id);
    }

    if (policiesData.autoBackup) { this.createBackup(fileEntry); }

    return modification;
  }
}
const agent = new RansomSafeAgent();
agent.start();

// Web Routes
app.get('/', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'index.html')); });
app.get('/dashboard', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'dashboard.html')); });
app.get('/alerts', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'alerts.html')); });
app.get('/backup', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'backup.html')); });
app.get('/settings', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'settings.html')); });
// Auth Routes
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;
  const user = usersData.users.find(u => u.username === username);
  if (!user) { return res.status(401).json({ error: 'Invalid username or password' }); }
  if (user.password !== hashPassword(password)) { return res.status(401).json({ error: 'Invalid username or password' }); }
  const token = generateToken();
  sessions[token] = user.id;
  res.json({ success: true, token, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
});
app.post('/api/auth/register', (req, res) => {
  const { username, email, password } = req.body;
  if (usersData.users.find(u => u.username === username)) { return res.status(400).json({ error: 'Username already exists' }); }
  if (usersData.users.find(u => u.email === email)) { return res.status(400).json({ error: 'Email already exists' }); }
  const newUser = { id: 'u' + (usersData.users.length + 1), username, email, password: hashPassword(password), role: 'user', createdAt: new Date().toISOString() };
  usersData.users.push(newUser);
  writeJsonFile(USERS_DB, usersData);
  res.json({ success: true, message: 'Account created successfully' });
});
app.post('/api/auth/forgot-password', (req, res) => {
  const { email } = req.body;
  const user = usersData.users.find(u => u.email === email);
  if (!user) { return res.status(200).json({ success: true, message: 'If an account exists, a reset link has been sent.' }); }
  const resetToken = generateToken();
  sessions['reset_' + resetToken] = user.id;
  res.json({ success: true, message: 'Password reset link sent to your email.', resetToken });
});
app.post('/api/auth/reset-password', (req, res) => {
  const { token, password } = req.body;
  const userId = sessions['reset_' + token];
  if (!userId) { return res.status(400).json({ error: 'Invalid or expired reset token' }); }
  const user = usersData.users.find(u => u.id === userId);
  if (user) {
    user.password = hashPassword(password);
    writeJsonFile(USERS_DB, usersData);
    delete sessions['reset_' + token];
    res.json({ success: true, message: 'Password reset successfully' });
  } else { res.status(400).json({ error: 'Invalid reset token' }); }
});
app.post('/api/auth/logout', (req, res) => {
  const token = req.headers['authorization'] || req.query.token;
  if (token && sessions[token]) { delete sessions[token]; }
  res.json({ success: true, message: 'Logged out successfully' });
});
app.get('/api/auth/me', (req, res) => {
  const token = req.headers['authorization'] || req.query.token;
  if (!token || !sessions[token]) { return res.status(401).json({ error: 'Not authenticated' }); }
  const user = usersData.users.find(u => u.id === sessions[token]);
  if (!user) { return res.status(401).json({ error: 'Not authenticated' }); }
  res.json({ success: true, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
});

// API Routes
app.get('/api/stats', (req, res) => {
  const totalFiles = filesData.monitored.length;
  const safeFiles = filesData.monitored.filter(f => f.status === 'safe').length;
  const modifiedFiles = filesData.monitored.filter(f => f.status === 'modified').length;
  const restoredFiles = filesData.monitored.filter(f => f.status === 'restored').length;
  const activeAlerts = alertsData.filter(a => a.status === 'active').length;
  const criticalAlerts = alertsData.filter(a => a.severity === 'critical').length;
  const totalBackups = backupsData.length;
  const agentStatus = agent.getStatus();
  res.json({ totalFiles, safeFiles, modifiedFiles, restoredFiles, activeAlerts, criticalAlerts, totalBackups, agentRunning: agentStatus.running, systemHealth: safeFiles === totalFiles ? 'healthy' : 'warning' });
});
app.get('/api/files', (req, res) => { res.json(filesData.monitored); });
app.get('/api/alerts', (req, res) => { res.json(alertsData); });
app.post('/api/alerts/:id/resolve', (req, res) => {
  const alert = alertsData.find(a => a.id === req.params.id);
  if (alert) { alert.status = 'resolved'; alert.resolvedAt = new Date().toISOString(); writeJsonFile(ALERTS_DB, alertsData); res.json({ success: true }); }
  else { res.status(404).json({ error: 'Alert not found' }); }
});
app.get('/api/backups', (req, res) => { res.json(backupsData); });
app.post('/api/backups/:id/restore', (req, res) => {
  const backup = backupsData.find(b => b.id === req.params.id);
  if (!backup) { return res.status(404).json({ error: 'Backup not found' }); }
  const fileEntry = filesData.monitored.find(f => f.id === backup.fileId);
  if (fileEntry) {
    fileEntry.status = 'restored';
    fileEntry.hash = backup.hash;
    fileEntry.lastModified = new Date().toISOString();
    writeJsonFile(FILES_DB, filesData);
    const incident = { id: uuidv4(), title: 'Manual File Recovery', description: `File "${backup.fileName}" restored from backup via dashboard.`, severity: 'high', status: 'resolved', createdAt: new Date().toISOString(), resolvedAt: new Date().toISOString(), affectedFiles: [backup.fileId], actions: [{ action: 'manual_restore', timestamp: new Date().toISOString(), details: `Restored from backup ${backup.id}` }] };
    incidentsData.unshift(incident);
    writeJsonFile(INCIDENTS_DB, incidentsData);
    res.json({ success: true, message: `File "${backup.fileName}" restored successfully` });
  } else { res.status(404).json({ error: 'File entry not found' }); }
});
app.get('/api/incidents', (req, res) => { res.json(incidentsData); });
app.get('/api/policies', (req, res) => { res.json(policiesData); });
app.put('/api/policies', (req, res) => {
  const updates = req.body;
  Object.assign(policiesData, updates);
  writeJsonFile(POLICIES_DB, policiesData);
  if (updates.bulkModificationThreshold !== undefined || updates.behaviourDetection !== undefined) {
    agent.BULK_THRESHOLD = policiesData.behaviourDetection ? policiesData.bulkModificationThreshold : 999999;
  }
  res.json({ success: true, policies: policiesData });
});
app.get('/api/agent/status', (req, res) => { res.json(agent.getStatus()); });
app.post('/api/simulate/modify', (req, res) => {
  const { fileId } = req.body;
  const fileEntry = filesData.monitored.find(f => f.id === fileId);
  if (!fileEntry) { return res.status(404).json({ error: 'File not found' }); }
  const modification = agent.simulateFileChange(fileEntry, 'simulated_edit');
  res.json({ success: true, modification });
});
app.post('/api/simulate/bulk', (req, res) => {
  const count = req.body.count || policiesData.bulkModificationThreshold;
  let triggered = 0;
  for (let i = 0; i < Math.min(count, filesData.monitored.length); i++) {
    const fileEntry = filesData.monitored[i];
    const mod = agent.simulateFileChange(fileEntry, 'simulated_bulk_edit');
    if (mod) triggered++;
  }
  res.json({ success: true, simulated: count, triggered });
});
app.get('/api/health', (req, res) => {
  res.json({ status: 'online', timestamp: new Date().toISOString(), agent: agent.getStatus(), version: '1.0.0' });
});
app.listen(PORT, () => {
  console.log('\n========================================');
  console.log('  RansomSafe v1.0.0');
  console.log('  Hybrid Ransomware Protection Solution');
  console.log('========================================');
  console.log(`  Server: http://localhost:${PORT}`);
  console.log(`  Dashboard: http://localhost:${PORT}/dashboard`);
  console.log(`  Agent: ${agent.isRunning ? 'RUNNING' : 'STOPPED'}`);
  console.log('========================================\n');
});