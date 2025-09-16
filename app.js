/**
 * Backend for E-Sevagram (Village Portal)
 * Single-file Express backend using JSON file storage (data.json).
 *
 * Features implemented:
 * - Citizen register & login (bcrypt hashed passwords)
 * - Admin login (credentials via env or defaults)
 * - JWT-based auth (citizen/admin)
 * - Create / list payments
 * - Create / list / update grievances
 * - Admin replies to grievances & sends notifications
 * - Simple "track" search endpoint for properties/grievances/payments
 *
 * NOTE: This is a minimal, easy-to-run backend meant to match the supplied frontend.
 * To run:
 * 1. npm init -y
 * 2. npm i express bcrypt jsonwebtoken cors uuid fs-extra
 * 3. node app.js
 *
 * Environment:
 * - PORT (optional)
 * - JWT_SECRET (recommended)
 * - ADMIN_ID, ADMIN_PASSWORD (optional)
 */

const express = require('express');
const fs = require('fs-extra');
const path = require('path');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { v4: uuidv4 } = require('uuid');

const DATA_FILE = path.join(__dirname, 'data.json');
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const ADMIN_ID = process.env.ADMIN_ID || 'sevagram';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '1235';
const SALT_ROUNDS = 10;

// Initialize data file with default structure if missing
async function initDataFile() {
  const exists = await fs.pathExists(DATA_FILE);
  if (!exists) {
    const initial = {
      citizens: [],        // { id, name, fatherName, phone, email, address, propertyId, aadhaar, passwordHash, payments:[], grievances:[], notifications:[] }
      grievances: [],      // { id, propertyId?, name, phone, category, subject, description, address, urgency, date, status, replies:[], resolvedDate? }
      payments: [],        // { id, propertyId, amount, taxType, method, bankName, accountNumber, ifsc, date, status }
      notifications: []    // { id, message, createdAt, forPropertyId? }  (admin messages)
    };
    await fs.writeJSON(DATA_FILE, initial, { spaces: 2 });
  }
}

// Read and write helpers
async function readData() {
  await initDataFile();
  return fs.readJSON(DATA_FILE);
}
async function writeData(obj) {
  await fs.writeJSON(DATA_FILE, obj, { spaces: 2 });
}

// Auth helpers
function generateToken(payload, expiresIn = '7d') {
  return jwt.sign(payload, JWT_SECRET, { expiresIn });
}
function authMiddleware(requiredRole = null) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Missing token' });
    try {
      const dec = jwt.verify(token, JWT_SECRET);
      if (requiredRole && dec.role !== requiredRole) {
        return res.status(403).json({ error: 'Insufficient privileges' });
      }
      req.user = dec;
      next();
    } catch (err) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  };
}

// Express app
const app = express();
app.use(cors());
app.use(express.json({ limit: '1mb' }));

// --- Public routes ---

// Healthcheck
app.get('/api/health', (req, res) => res.json({ status: 'ok', timestamp: new Date().toISOString() }));

// Register citizen
app.post('/api/register', async (req, res) => {
  try {
    const {
      name, fatherName, phone, email, address,
      propertyId, aadhaar, password
    } = req.body;

    if (!name || !propertyId || !aadhaar || !password || !phone) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const data = await readData();

    // Check uniqueness of propertyId or aadhaar
    if (data.citizens.some(c => c.propertyId === propertyId || c.aadhaar === aadhaar)) {
      return res.status(409).json({ error: 'User with this Property ID or Aadhaar already exists' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    const newCitizen = {
      id: uuidv4(),
      name,
      fatherName: fatherName || '',
      phone,
      email: email || '',
      address: address || '',
      propertyId,
      aadhaar,
      passwordHash,
      payments: [],
      grievances: [],
      notifications: []
    };

    data.citizens.push(newCitizen);
    await writeData(data);

    return res.json({ message: 'Registration successful', id: newCitizen.id });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Citizen login (by propertyId or aadhaar)
app.post('/api/login', async (req, res) => {
  try {
    const { identifier, password } = req.body;
    if (!identifier || !password) return res.status(400).json({ error: 'Missing fields' });

    const data = await readData();
    const citizen = data.citizens.find(c => c.propertyId === identifier || c.aadhaar === identifier);
    if (!citizen) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, citizen.passwordHash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = generateToken({ uid: citizen.id, role: 'citizen', propertyId: citizen.propertyId });
    return res.json({ message: 'Login successful', token, citizen: { id: citizen.id, name: citizen.name, propertyId: citizen.propertyId } });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Admin login (simple)
app.post('/api/admin/login', async (req, res) => {
  try {
    const { adminId, adminPassword } = req.body;
    if (!adminId || !adminPassword) return res.status(400).json({ error: 'Missing fields' });

    if (adminId === ADMIN_ID && adminPassword === ADMIN_PASSWORD) {
      const token = generateToken({ role: 'admin', adminId }, '30d');
      return res.json({ message: 'Admin login successful', token });
    } else {
      return res.status(401).json({ error: 'Invalid admin credentials' });
    }
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Submit grievance (public or logged in citizen)
app.post('/api/grievances', async (req, res) => {
  try {
    const {
      propertyId, name, phone, category, subject, description, address, urgency
    } = req.body;

    if (!name || !phone || !category || !subject || !description || !address || !urgency) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const data = await readData();
    const newGriev = {
      id: `GRV-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      propertyId: propertyId || null,
      name,
      phone,
      category,
      subject,
      description,
      address,
      urgency,
      date: new Date().toISOString(),
      status: 'Pending',
      replies: []
    };

    data.grievances.push(newGriev);

    // attach to citizen if propertyId matches
    if (propertyId) {
      const citizen = data.citizens.find(c => c.propertyId === propertyId);
      if (citizen) {
        citizen.grievances.push(newGriev.id);
      }
    }

    await writeData(data);
    return res.json({ message: 'Grievance submitted', grievanceId: newGriev.id });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Track search endpoint: search by grievance id or property id
app.get('/api/track/:id', async (req, res) => {
  try {
    const q = req.params.id;
    const data = await readData();

    const matchedGrievances = data.grievances.filter(g => g.id.includes(q) || (g.propertyId && g.propertyId === q));
    const matchedPayments = data.payments.filter(p => p.propertyId === q);
    const matchedCitizens = data.citizens.filter(c => c.propertyId === q || c.aadhaar === q);

    return res.json({
      grievances: matchedGrievances,
      payments: matchedPayments,
      citizens: matchedCitizens
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// --- Protected citizen routes ---

// Get current citizen profile & notifications
app.get('/api/citizen/me', authMiddleware('citizen'), async (req, res) => {
  try {
    const data = await readData();
    const citizen = data.citizens.find(c => c.id === req.user.uid || c.propertyId === req.user.propertyId);
    if (!citizen) return res.status(404).json({ error: 'Citizen not found' });

    // Return basic profile (hide passwordHash)
    const { passwordHash, ...rest } = citizen;
    return res.json({ citizen: rest, notifications: citizen.notifications || [] });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Create a payment (citizen)
app.post('/api/payments', authMiddleware('citizen'), async (req, res) => {
  try {
    const {
      propertyId, amount, taxType, method, bankName, accountNumber, ifsc
    } = req.body;

    if (!propertyId || !amount || !taxType || !method) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const data = await readData();
    const citizen = data.citizens.find(c => c.propertyId === propertyId);
    if (!citizen) return res.status(404).json({ error: 'Property ID not found' });

    const payment = {
      id: `PAY-${Date.now()}`,
      propertyId,
      amount: parseFloat(amount),
      taxType,
      method,
      bankName: bankName || null,
      accountNumber: accountNumber || null,
      ifsc: ifsc || null,
      date: new Date().toISOString(),
      status: 'Completed'
    };

    data.payments.push(payment);
    citizen.payments.push(payment.id);
    await writeData(data);

    // Add a simple notification to citizen
    citizen.notifications = citizen.notifications || [];
    citizen.notifications.push({ id: uuidv4(), message: `Payment ${payment.id} of ₹${payment.amount} received`, createdAt: new Date().toISOString() });
    await writeData(data);

    return res.json({ message: 'Payment recorded', payment });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Get payments for logged-in citizen
app.get('/api/payments/me', authMiddleware('citizen'), async (req, res) => {
  try {
    const data = await readData();
    const citizen = data.citizens.find(c => c.id === req.user.uid);
    if (!citizen) return res.status(404).json({ error: 'Citizen not found' });

    const myPayments = data.payments.filter(p => p.propertyId === citizen.propertyId);
    return res.json({ payments: myPayments });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Get citizen-specific notifications
app.get('/api/notifications/me', authMiddleware('citizen'), async (req, res) => {
  try {
    const data = await readData();
    const citizen = data.citizens.find(c => c.id === req.user.uid);
    if (!citizen) return res.status(404).json({ error: 'Citizen not found' });

    return res.json({ notifications: citizen.notifications || [] });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// --- Admin protected endpoints ---

// List citizens (admin)
app.get('/api/admin/citizens', authMiddleware('admin'), async (req, res) => {
  try {
    const data = await readData();
    // Return citizens without passwordHash
    const safe = data.citizens.map(({ passwordHash, ...rest }) => rest);
    return res.json({ citizens: safe });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// List all payments (admin)
app.get('/api/admin/payments', authMiddleware('admin'), async (req, res) => {
  try {
    const data = await readData();
    return res.json({ payments: data.payments });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// List all grievances (admin)
app.get('/api/admin/grievances', authMiddleware('admin'), async (req, res) => {
  try {
    const data = await readData();
    return res.json({ grievances: data.grievances });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Update grievance status (admin)
app.put('/api/admin/grievances/:id/status', authMiddleware('admin'), async (req, res) => {
  try {
    const grievanceId = req.params.id;
    const { status } = req.body;
    if (!status) return res.status(400).json({ error: 'Missing status' });

    const data = await readData();
    const idx = data.grievances.findIndex(g => g.id === grievanceId);
    if (idx === -1) return res.status(404).json({ error: 'Grievance not found' });

    data.grievances[idx].status = status;
    if (status === 'Resolved') {
      data.grievances[idx].resolvedDate = new Date().toISOString();
    }
    await writeData(data);

    // Optionally notify associated citizen(s)
    const propertyId = data.grievances[idx].propertyId;
    if (propertyId) {
      const citizen = data.citizens.find(c => c.propertyId === propertyId);
      if (citizen) {
        citizen.notifications = citizen.notifications || [];
        citizen.notifications.push({ id: uuidv4(), message: `Your grievance ${grievanceId} status updated to: ${status}`, createdAt: new Date().toISOString() });
        await writeData(data);
      }
    }

    return res.json({ message: 'Status updated', grievance: data.grievances[idx] });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Admin reply to grievance
app.post('/api/admin/grievances/:id/reply', authMiddleware('admin'), async (req, res) => {
  try {
    const grievanceId = req.params.id;
    const { message } = req.body;
    if (!message) return res.status(400).json({ error: 'Missing message' });

    const data = await readData();
    const idx = data.grievances.findIndex(g => g.id === grievanceId);
    if (idx === -1) return res.status(404).json({ error: 'Grievance not found' });

    const reply = { id: uuidv4(), sender: 'Admin', message, date: new Date().toISOString() };
    data.grievances[idx].replies.push(reply);
    await writeData(data);

    // Notify citizen if propertyId present
    const propertyId = data.grievances[idx].propertyId;
    if (propertyId) {
      const citizen = data.citizens.find(c => c.propertyId === propertyId);
      if (citizen) {
        citizen.notifications = citizen.notifications || [];
        citizen.notifications.push({ id: uuidv4(), message: `Admin replied to your grievance ${grievanceId}: ${message}`, createdAt: new Date().toISOString() });
        await writeData(data);
      }
    }

    return res.json({ message: 'Reply added', reply });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Admin send broadcast notification (optionally targeted by propertyId)
app.post('/api/admin/notifications', authMiddleware('admin'), async (req, res) => {
  try {
    const { message, propertyId } = req.body;
    if (!message) return res.status(400).json({ error: 'Missing message' });

    const data = await readData();
    const note = { id: uuidv4(), message, createdAt: new Date().toISOString(), propertyId: propertyId || null };
    data.notifications.push(note);

    // If propertyId provided, push to that citizen; else push to all citizens
    if (propertyId) {
      const citizen = data.citizens.find(c => c.propertyId === propertyId);
      if (citizen) {
        citizen.notifications = citizen.notifications || [];
        citizen.notifications.push({ id: uuidv4(), message, createdAt: new Date().toISOString() });
      }
    } else {
      data.citizens.forEach(c => {
        c.notifications = c.notifications || [];
        c.notifications.push({ id: uuidv4(), message, createdAt: new Date().toISOString() });
      });
    }

    await writeData(data);
    return res.json({ message: 'Notification sent', note });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Admin download/export data (basic)
app.get('/api/admin/export', authMiddleware('admin'), async (req, res) => {
  try {
    const data = await readData();
    res.setHeader('Content-Disposition', 'attachment; filename=export.json');
    res.setHeader('Content-Type', 'application/json');
    return res.send(JSON.stringify(data, null, 2));
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// --- Utilities & fallback ---

// Simple pagination-safe list endpoints
app.get('/api/grievances', async (req, res) => {
  try {
    const data = await readData();
    return res.json({ grievances: data.grievances });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});
app.get('/api/payments', async (req, res) => {
  try {
    const data = await readData();
    return res.json({ payments: data.payments });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Catch-all
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Start server
(async () => {
  await initDataFile();
  app.listen(PORT, () => {
    console.log(`E-Sevagram backend running on http://localhost:${PORT}`);
    console.log(`Admin credentials: ${ADMIN_ID} / ${ADMIN_PASSWORD} (env override via ADMIN_ID & ADMIN_PASSWORD)`);
  });
})();
