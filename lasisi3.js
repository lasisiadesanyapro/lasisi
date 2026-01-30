// Inkotion Blog Platform - Backend Server
// Requirements: npm install express cors bcrypt jsonwebtoken body-parser

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(express.json());

// In-memory database (replace with MongoDB/PostgreSQL in production)
let users = [];
let posts = [];

// Helper function to generate user ID
const generateId = () => Date.now() + Math.random().toString(36).substr(2, 9);

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Invalid or expired token' });
        }
        req.user = user;
        next();
    });
};

// ============ AUTH ROUTES ============

// Sign Up
app.post('/api/auth/signup', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // Validate input
        if (!name || !email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        if (password.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }

        // Check if user already exists
        const existingUser = users.find(u => u.email.toLowerCase() === email.toLowerCase());
        if (existingUser) {
            return res.status(409).json({ error: 'User with this email already exists' });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create new user
        const newUser = {
            id: generateId(),
            name: name.trim(),
            email: email.toLowerCase().trim(),
            password: hashedPassword,
            createdAt: new Date().toISOString()
        };

        users.push(newUser);

        // Generate JWT token
        const token = jwt.sign(
            { id: newUser.id, email: newUser.email },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.status(201).json({
            message: 'Account created successfully',
            token,
            user: {
                id: newUser.id,
                name: newUser.name,
                email: newUser.email
            }
        });
    } catch (error) {
        console.error('Signup error:', error);
        res.status(500).json({ error: 'Server error during signup' });
    }
});

// Sign In
app.post('/api/auth/signin', async (req, res) => {
    try {
        const { email, password } = req.body;

        // Validate input
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required' });
        }

        // Find user
        const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
        if (!user) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        // Check password
        const isValidPassword = await bcrypt.compare(password, user.password);
        if (!isValidPassword) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        // Generate JWT token
        const token = jwt.sign(
            { id: user.id, email: user.email },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            message: 'Sign in successful',
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });
    } catch (error) {
        console.error('Signin error:', error);
        res.status(500).json({ error: 'Server error during signin' });
    }
});

// Forgot Password - Verify Email
app.post('/api/auth/forgot-password', (req, res) => {
    try {
        const { email } = req.body;

        const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
        if (!user) {
            return res.status(404).json({ error: 'No account found with this email' });
        }

        // In production, send a reset token via email
        // For now, we'll return a reset token
        const resetToken = jwt.sign(
            { id: user.id, email: user.email },
            JWT_SECRET,
            { expiresIn: '15m' }
        );

        res.json({
            message: 'Account found',
            resetToken
        });
    } catch (error) {
        console.error('Forgot password error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Reset Password
app.post('/api/auth/reset-password', async (req, res) => {
    try {
        const { resetToken, newPassword } = req.body;

        if (!resetToken || !newPassword) {
            return res.status(400).json({ error: 'Reset token and new password are required' });
        }

        if (newPassword.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }

        // Verify reset token
        let decoded;
        try {
            decoded = jwt.verify(resetToken, JWT_SECRET);
        } catch (err) {
            return res.status(403).json({ error: 'Invalid or expired reset token' });
        }

        // Find user and update password
        const user = users.find(u => u.id === decoded.id);
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        user.password = hashedPassword;

        res.json({ message: 'Password reset successful' });
    } catch (error) {
        console.error('Reset password error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ POST ROUTES ============

// Get All Posts (with pagination and filtering)
app.get('/api/posts', authenticateToken, (req, res) => {
    try {
        const { page = 1, limit = 6, filter = 'all' } = req.query;
        
        let filteredPosts = [...posts];
        
        // Filter by user if requested
        if (filter === 'my') {
            filteredPosts = posts.filter(p => p.authorId === req.user.id);
        }
        
        // Sort by date (newest first)
        filteredPosts.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        
        // Pagination
        const startIndex = (page - 1) * limit;
        const endIndex = startIndex + parseInt(limit);
        const paginatedPosts = filteredPosts.slice(startIndex, endIndex);
        
        res.json({
            posts: paginatedPosts,
            currentPage: parseInt(page),
            totalPages: Math.ceil(filteredPosts.length / limit),
            totalPosts: filteredPosts.length
        });
    } catch (error) {
        console.error('Get posts error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Create Post
app.post('/api/posts', authenticateToken, (req, res) => {
    try {
        const { title, content } = req.body;
        
        if (!title || !content) {
            return res.status(400).json({ error: 'Title and content are required' });
        }
        
        // Find user
        const user = users.find(u => u.id === req.user.id);
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }
        
        const newPost = {
            id: generateId(),
            title: title.trim(),
            content: content.trim(),
            authorId: user.id,
            authorName: user.name,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        };
        
        posts.unshift(newPost);
        
        res.status(201).json({
            message: 'Post created successfully',
            post: newPost
        });
    } catch (error) {
        console.error('Create post error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Update Post
app.put('/api/posts/:id', authenticateToken, (req, res) => {
    try {
        const { id } = req.params;
        const { title, content } = req.body;
        
        const post = posts.find(p => p.id === id);
        
        if (!post) {
            return res.status(404).json({ error: 'Post not found' });
        }
        
        // Check if user owns the post
        if (post.authorId !== req.user.id) {
            return res.status(403).json({ error: 'You can only edit your own posts' });
        }
        
        if (title) post.title = title.trim();
        if (content) post.content = content.trim();
        post.updatedAt = new Date().toISOString();
        
        res.json({
            message: 'Post updated successfully',
            post
        });
    } catch (error) {
        console.error('Update post error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Delete Post
app.delete('/api/posts/:id', authenticateToken, (req, res) => {
    try {
        const { id } = req.params;
        
        const postIndex = posts.findIndex(p => p.id === id);
        
        if (postIndex === -1) {
            return res.status(404).json({ error: 'Post not found' });
        }
        
        const post = posts[postIndex];
        
        // Check if user owns the post
        if (post.authorId !== req.user.id) {
            return res.status(403).json({ error: 'You can only delete your own posts' });
        }
        
        posts.splice(postIndex, 1);
        
        res.json({ message: 'Post deleted successfully' });
    } catch (error) {
        console.error('Delete post error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get User Profile
app.get('/api/user/profile', authenticateToken, (req, res) => {
    try {
        const user = users.find(u => u.id === req.user.id);
        
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }
        
        res.json({
            id: user.id,
            name: user.name,
            email: user.email,
            createdAt: user.createdAt
        });
    } catch (error) {
        console.error('Get profile error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'Inkotion API is running' });
});

// ============ ADMIN/DEBUG ROUTES (Remove in production!) ============

// View all users (without passwords)
app.get('/api/admin/users', (req, res) => {
    const usersWithoutPasswords = users.map(user => ({
        id: user.id,
        name: user.name,
        email: user.email,
        createdAt: user.createdAt
    }));
    
    res.json({
        totalUsers: users.length,
        users: usersWithoutPasswords
    });
});

// View all posts
app.get('/api/admin/posts', (req, res) => {
    res.json({
        totalPosts: posts.length,
        posts: posts
    });
});

// View database statistics
app.get('/api/admin/stats', (req, res) => {
    const stats = {
        totalUsers: users.length,
        totalPosts: posts.length,
        postsByUser: {}
    };
    
    users.forEach(user => {
        const userPosts = posts.filter(p => p.authorId === user.id);
        stats.postsByUser[user.name] = {
            email: user.email,
            postCount: userPosts.length
        };
    });
    
    res.json(stats);
});

// Start server
app.listen(PORT, () => {
    console.log(`🚀 Inkotion server running on http://localhost:${PORT}`);
    console.log(`📝 API endpoints available at http://localhost:${PORT}/api`);
});

// Export for testing
module.exports = app;