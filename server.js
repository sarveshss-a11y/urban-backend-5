const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const path = require('path');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

// Middleware
app.use(cors({
    origin: process.env.NODE_ENV === 'production' 
        ? ['https://markexplorerbysarvesh.netlify.app'] // Replace with your Netlify URL
        : ['http://localhost:3000', 'http://localhost:3001', 'http://127.0.0.1:5500']
}));
app.use(express.json());

// Serve static files in production
// Update these lines in your server.js:
// Serve static files from root folder
app.use(express.static(path.join(__dirname)));

// For all other requests, send index.html
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// --- MONGODB SETUP ---

// Connect to MongoDB
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log('Connected to MongoDB'))
    .catch(err => console.error('Could not connect to MongoDB...', err));

// Define User Schema
const userSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        unique: true
    },
    password: {
        type: String,
        required: true
    },
    folders: {
        type: Array,
        default: []
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

const User = mongoose.model('User', userSchema);

// Simple token functions (no jwt dependency needed)
const createToken = (payload) => {
    return Buffer.from(JSON.stringify(payload)).toString('base64');
};

const verifyToken = (token) => {
    try {
        return JSON.parse(Buffer.from(token, 'base64').toString());
    } catch (error) {
        throw new Error('Invalid token');
    }
};

// Middleware to verify token
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(401).send({ message: 'Access token required' });
    }

    try {
        const user = verifyToken(token);
        req.user = user;
        next();
    } catch (err) {
        return res.status(403).send({ message: 'Invalid or expired token' });
    }
};

// --- AUTHENTICATION ENDPOINTS ---

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.status(200).send({ message: 'Server is running' });
});

// User signup endpoint
app.post('/api/signup', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).send({ message: 'Username and password are required' });
    }

    try {
        // Check if the user already exists in MongoDB
        let user = await User.findOne({ username });
        if (user) {
            return res.status(409).send({ message: 'Username already exists' });
        }

        // Hash the password
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        // Create user
        user = new User({
            username,
            password: hashedPassword
        });

        await user.save();

        // Create a token
        const token = createToken({ userId: user._id, username: user.username });

        res.status(201).send({ 
            message: 'User created successfully', 
            token,
            user: { username: user.username }
        });
    } catch (error) {
        console.error('Error creating user:', error);
        res.status(500).send({ message: 'Failed to create user' });
    }
});

// User login endpoint
app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;

    try {
        const user = await User.findOne({ username });
        if (!user) {
            return res.status(401).send({ message: 'Invalid username or password' });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).send({ message: 'Invalid username or password' });
        }

        // Create a token
        const token = createToken({ userId: user._id, username: user.username });

        res.status(200).send({ 
            message: 'Logged in successfully', 
            token,
            user: { username: user.username }
        });
    } catch (error) {
        console.error('Error during login:', error);
        res.status(500).send({ message: 'Failed to log in' });
    }
});

// Get user data endpoint
app.get('/api/user', authenticateToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.userId).select('-password');
        if (!user) {
            return res.status(404).send({ message: 'User not found' });
        }
        
        res.status(200).send({ user });
    } catch (error) {
        console.error('Error fetching user data:', error);
        res.status(500).send({ message: 'Failed to fetch user data' });
    }
});

// Save user data endpoint
app.post('/api/user/data', authenticateToken, async (req, res) => {
    try {
        const { folders } = req.body;
        
        const user = await User.findByIdAndUpdate(
            req.user.userId,
            { folders },
            { new: true }
        ).select('-password');
        
        if (!user) {
            return res.status(404).send({ message: 'User not found' });
        }
        
        res.status(200).send({ message: 'Data saved successfully', user });
    } catch (error) {
        console.error('Error saving user data:', error);
        res.status(500).send({ message: 'Failed to save data' });
    }
});

// Serve the frontend in production
if (process.env.NODE_ENV === 'production') {
    app.get('*', (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'index.html'));
    });
}

app.listen(port, () => {
    console.log(`Server listening at port ${port}`);
});