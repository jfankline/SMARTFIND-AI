// backend/app.js
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { PrismaClient } = require('@prisma/client');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const { v4: uuidv4 } = require('uuid');
const { sendNotification } = require('./services/notificationService');
const { matchItemWithAI } = require('./services/aiMatchingService');

const app = express();
const prisma = new PrismaClient();

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});
app.use('/api/', limiter);

// File upload configuration
const storage = multer.diskStorage({
  destination: './uploads/',
  filename: (req, file, cb) => {
    cb(null, uuidv4() + path.extname(file.originalname));
  }
});
const upload = multer({ 
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    if (mimetype && extname) return cb(null, true);
    cb(new Error('Only image files are allowed'));
  }
});

// Auth middleware
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await prisma.user.findUnique({ where: { id: decoded.userId } });
    if (!user) throw new Error();
    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
};

// Auth Routes
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name, studentId } = req.body;
    
    // Validate campus email
    if (!email.endsWith('@campus.edu')) {
      return res.status(400).json({ error: 'Only campus email addresses allowed' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: {
        email,
        name,
        studentId,
        password: hashedPassword
      }
    });
    
    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, email: user.email, name: user.name, points: user.points } });
  } catch (error) {
    res.status(400).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await prisma.user.findUnique({ where: { email } });
    
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, email: user.email, name: user.name, points: user.points } });
  } catch (error) {
    res.status(400).json({ error: 'Login failed' });
  }
});

// Lost Items Routes
app.post('/api/lost-items', authenticateToken, async (req, res) => {
  try {
    const { title, description, category, keywords } = req.body;
    
    const lostItem = await prisma.lostItem.create({
      data: {
        userId: req.user.id,
        title,
        description,
        category,
        keywords,
        status: 'LOST'
      }
    });
    
    // Trigger AI matching in background
    matchItemWithAI(lostItem.id, null);
    
    res.json(lostItem);
  } catch (error) {
    res.status(400).json({ error: 'Failed to create lost item report' });
  }
});

// Found Items Routes
app.post('/api/found-items', authenticateToken, upload.single('image'), async (req, res) => {
  try {
    const { title, description, category, location } = JSON.parse(req.body.data);
    const imageUrl = `/uploads/${req.file.filename}`;
    
    const foundItem = await prisma.foundItem.create({
      data: {
        userId: req.user.id,
        title,
        description,
        category,
        imageUrl,
        location,
        status: 'FOUND'
      }
    });
    
    // Award points for quick posting
    await awardPoints(req.user.id, 5, 'Quick posting bonus');
    
    // Trigger AI matching
    matchItemWithAI(null, foundItem.id);
    
    res.json(foundItem);
  } catch (error) {
    res.status(400).json({ error: 'Failed to create found item report' });
  }
});

// Matching Routes
app.get('/api/matches/user', authenticateToken, async (req, res) => {
  try {
    const matches = await prisma.match.findMany({
      where: {
        OR: [
          { lostItem: { userId: req.user.id } },
          { foundItem: { userId: req.user.id } }
        ]
      },
      include: {
        lostItem: {
          include: { user: { select: { id: true, name: true, email: true } } }
        },
        foundItem: {
          include: { user: { select: { id: true, name: true, email: true } } }
        }
      },
      orderBy: { createdAt: 'desc' }
    });
    
    res.json(matches);
  } catch (error) {
    res.status(400).json({ error: 'Failed to fetch matches' });
  }
});

app.post('/api/matches/:matchId/accept', authenticateToken, async (req, res) => {
  try {
    const match = await prisma.match.update({
      where: { id: req.params.matchId },
      data: { status: 'ACCEPTED' }
    });
    
    // Award points when match is accepted
    await awardPoints(match.lostItem.userId, 10, 'Item match found');
    await awardPoints(match.foundItem.userId, 10, 'Item match found');
    
    // Check for badges
    await checkAndAwardBadges(match.lostItem.userId);
    await checkAndAwardBadges(match.foundItem.userId);
    
    res.json(match);
  } catch (error) {
    res.status(400).json({ error: 'Failed to accept match' });
  }
});

// Messaging Routes
app.post('/api/messages', authenticateToken, async (req, res) => {
  try {
    const { matchId, content } = req.body;
    
    const message = await prisma.message.create({
      data: {
        matchId,
        senderId: req.user.id,
        content
      }
    });
    
    // Send notification to recipient
    const match = await prisma.match.findUnique({
      where: { id: matchId },
      include: { lostItem: true, foundItem: true }
    });
    
    const recipientId = match.lostItem.userId === req.user.id 
      ? match.foundItem.userId 
      : match.lostItem.userId;
    
    await sendNotification(recipientId, {
      type: 'MESSAGE_RECEIVED',
      title: 'New message',
      content: `${req.user.name} sent you a message`,
      data: { matchId }
    });
    
    res.json(message);
  } catch (error) {
    res.status(400).json({ error: 'Failed to send message' });
  }
});

app.get('/api/messages/match/:matchId', authenticateToken, async (req, res) => {
  try {
    const messages = await prisma.message.findMany({
      where: { matchId: req.params.matchId },
      include: { sender: { select: { id: true, name: true } } },
      orderBy: { createdAt: 'asc' }
    });
    
    res.json(messages);
  } catch (error) {
    res.status(400).json({ error: 'Failed to fetch messages' });
  }
});

// Leaderboard Routes
app.get('/api/leaderboard', async (req, res) => {
  try {
    const leaderboard = await prisma.user.findMany({
      select: {
        id: true,
        name: true,
        points: true,
        badges: true
      },
      orderBy: { points: 'desc' },
      take: 50
    });
    
    res.json(leaderboard);
  } catch (error) {
    res.status(400).json({ error: 'Failed to fetch leaderboard' });
  }
});

// Helper functions
async function awardPoints(userId, points, reason) {
  const user = await prisma.user.update({
    where: { id: userId },
    data: { points: { increment: points } }
  });
  
  await sendNotification(userId, {
    type: 'POINTS_EARNED',
    title: 'Points Earned!',
    content: `You earned ${points} SmartFind Points for: ${reason}`,
    data: { points, total: user.points }
  });
  
  return user;
}

async function checkAndAwardBadges(userId) {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    include: {
      matches: {
        where: { status: 'RESOLVED' }
      },
      foundItems: true
    }
  });
  
  const resolvedMatchesCount = user.matches.length;
  const foundItemsCount = user.foundItems.length;
  
  // Top Finder badge
  if (foundItemsCount >= 10 && !user.badges.some(b => b.type === 'TOP_FINDER')) {
    await prisma.badge.create({
      data: {
        userId,
        type: 'TOP_FINDER'
      }
    });
    await sendNotification(userId, {
      type: 'BADGE_EARNED',
      title: 'Badge Unlocked!',
      content: 'Congratulations! You earned the Top Finder badge!'
    });
  }
  
  // Campus Hero badge
  if (resolvedMatchesCount >= 20 && !user.badges.some(b => b.type === 'CAMPUS_HERO')) {
    await prisma.badge.create({
      data: {
        userId,
        type: 'CAMPUS_HERO'
      }
    });
    await sendNotification(userId, {
      type: 'BADGE_EARNED',
      title: 'Badge Unlocked!',
      content: 'Amazing! You earned the Campus Hero badge!'
    });
  }
}

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});