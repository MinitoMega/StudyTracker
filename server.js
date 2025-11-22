const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-in-production';

// Middleware
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// MongoDB connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/studyboard', {
    useNewUrlParser: true,
    useUnifiedTopology: true,
});

const db = mongoose.connection;
db.on('error', console.error.bind(console, 'MongoDB connection error:'));
db.once('open', () => {
    console.log('Connected to MongoDB successfully');
});

// MongoDB Schemas - UPDATED WITH TAGS AND AI FIELDS
const userSchema = new mongoose.Schema({
    firstName: { type: String, required: true },
    lastName: { type: String, required: true },
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    avatar: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now }
});

const boardSchema = new mongoose.Schema({
    name: { type: String, required: true },
    description: { type: String, default: '' },
    progress: { type: Number, default: 0 },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    isShared: { type: Boolean, default: false },
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date, default: Date.now }
});

const resourceSchema = new mongoose.Schema({
    title: { type: String, required: true },
    type: { type: String, enum: ['video', 'reading', 'practice', 'pdf'], required: true },
    url: { type: String, default: '' },
    fileName: { type: String, default: '' },
    fileSize: { type: String, default: '' },
    filePath: { type: String, default: '' },
    status: { type: String, enum: ['todo', 'progress', 'completed'], default: 'todo' },
    progress: { type: Number, default: 0 },
    boardId: { type: mongoose.Schema.Types.ObjectId, ref: 'Board', required: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    tags: [{ type: String }], // NEW: Support for tags
    preview: { // NEW: Support for link previews
        title: String,
        description: String,
        image: String,
        siteName: String,
        type: String,
        duration: String,
        views: String
    },
    createdAt: { type: Date, default: Date.now }
});

const shareSchema = new mongoose.Schema({
    token: { type: String, required: true, unique: true },
    boardId: { type: mongoose.Schema.Types.ObjectId, ref: 'Board', required: true },
    ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    permission: { type: String, enum: ['view', 'edit'], default: 'view' },
    isActive: { type: Boolean, default: true },
    createdAt: { type: Date, default: Date.now },
    expiresAt: { type: Date }
});

const sharedBoardSchema = new mongoose.Schema({
    originalBoardId: { type: mongoose.Schema.Types.ObjectId, ref: 'Board', required: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    permission: { type: String, enum: ['view', 'edit'], required: true },
    sharedAt: { type: Date, default: Date.now }
});

// NEW: Chat message schema
const chatMessageSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    message: { type: String, required: true },
    response: { type: String, required: true },
    timestamp: { type: Date, default: Date.now }
});

// NEW: AI Generated Content schema
const aiContentSchema = new mongoose.Schema({
    resourceId: { type: mongoose.Schema.Types.ObjectId, ref: 'Resource', required: true },
    type: { type: String, enum: ['summary', 'flashcards', 'notes', 'keywords'], required: true },
    content: { type: mongoose.Schema.Types.Mixed, required: true }, // Can store different types of content
    createdAt: { type: Date, default: Date.now }
});

// Models
const User = mongoose.model('User', userSchema);
const Board = mongoose.model('Board', boardSchema);
const Resource = mongoose.model('Resource', resourceSchema);
const Share = mongoose.model('Share', shareSchema);
const SharedBoard = mongoose.model('SharedBoard', sharedBoardSchema);
const ChatMessage = mongoose.model('ChatMessage', chatMessageSchema); // NEW
const AIContent = mongoose.model('AIContent', aiContentSchema); // NEW

// Create uploads directory if it doesn't exist
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
    console.log('Uploads directory created:', uploadsDir);
}

// Multer configuration for file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'uploads/');
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, 'pdf-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({
    storage: storage,
    limits: {
        fileSize: 10 * 1024 * 1024 // 10MB limit
    },
    fileFilter: (req, file, cb) => {
        if (file.mimetype === 'application/pdf') {
            cb(null, true);
        } else {
            cb(new Error('Only PDF files are allowed'), false);
        }
    }
});

// Middleware to verify JWT token
const authenticateToken = async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ success: false, message: 'Access token required' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = await User.findById(decoded.userId).select('-password');
        if (!req.user) {
            return res.status(401).json({ success: false, message: 'User not found' });
        }
        next();
    } catch (error) {
        console.error('JWT verification error:', error);
        return res.status(403).json({ success: false, message: 'Invalid or expired token' });
    }
};

// Utility function to generate share token
function generateShareToken() {
    return crypto.randomBytes(16).toString('hex');
}

// Utility function to format file size
function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// Utility function to update board progress
async function updateBoardProgress(boardId) {
    try {
        const resources = await Resource.find({ boardId });
        
        if (resources.length === 0) {
            await Board.findByIdAndUpdate(boardId, { progress: 0, updatedAt: new Date() });
            return;
        }

        const totalProgress = resources.reduce((sum, resource) => sum + resource.progress, 0);
        const avgProgress = Math.round(totalProgress / resources.length);

        await Board.findByIdAndUpdate(boardId, { 
            progress: avgProgress,
            updatedAt: new Date()
        });
    } catch (error) {
        console.error('Update board progress error:', error);
    }
}

// NEW: AI Service for generating content
class AIService {
    async generateSummary(resource) {
        // Simulate AI processing delay
        await new Promise(resolve => setTimeout(resolve, 2000));
        
        const mockSummaries = {
            video: `This video "${resource.title}" covers important concepts that are essential for understanding the topic. Key points include fundamental principles, practical applications, and real-world examples that help reinforce learning.`,
            reading: `The reading material "${resource.title}" provides comprehensive coverage of the subject matter. It discusses core concepts, presents evidence and examples, and offers insights that are valuable for deeper understanding.`,
            practice: `This practice resource "${resource.title}" helps reinforce learning through hands-on exercises. It challenges your understanding and provides opportunities to apply theoretical knowledge in practical scenarios.`,
            pdf: `The PDF document "${resource.title}" contains detailed information organized in a structured format. It serves as a valuable reference with clear explanations, diagrams, and comprehensive coverage of the topic.`
        };

        return {
            summary: mockSummaries[resource.type] || `This resource "${resource.title}" provides valuable learning material that covers essential concepts and practical applications in the field.`,
            keyPoints: [
                'Understanding fundamental concepts',
                'Applying knowledge in practical scenarios',
                'Reinforcing learning through examples',
                'Building a strong foundation for advanced topics'
            ],
            keywords: ['learning', 'concepts', 'application', 'principles', 'understanding', 'knowledge', 'skills', 'development']
        };
    }

    async generateFlashcards(resource) {
        await new Promise(resolve => setTimeout(resolve, 2500));
        
        return [
            {
                id: '1',
                question: `What is the main concept discussed in ${resource.title}?`,
                answer: 'The main concept focuses on understanding fundamental principles and their practical applications in real-world scenarios.'
            },
            {
                id: '2',
                question: `How does ${resource.title} apply to practical situations?`,
                answer: 'It provides examples, case studies, and exercises that demonstrate how theoretical knowledge can be implemented in actual scenarios.'
            },
            {
                id: '3',
                question: 'What are the key takeaways from this resource?',
                answer: 'Key takeaways include mastering core concepts, understanding application methods, and developing problem-solving skills.'
            },
            {
                id: '4',
                question: 'Why is this topic important for learning?',
                answer: 'This topic forms the foundation for more advanced concepts and is essential for comprehensive understanding of the subject.'
            },
            {
                id: '5',
                question: 'What skills can be developed through this resource?',
                answer: 'Critical thinking, analytical skills, practical application abilities, and deeper subject understanding can be developed.'
            }
        ];
    }

    async generateNotes(resource) {
        await new Promise(resolve => setTimeout(resolve, 1800));
        
        return {
            title: `Study Notes: ${resource.title}`,
            content: `
                <h4>Key Concepts</h4>
                <p>This resource covers several important concepts related to ${resource.title}. The main ideas include:</p>
                <ul>
                    <li>Fundamental principles that form the basis of the topic</li>
                    <li>Practical applications in various contexts</li>
                    <li>Common challenges and how to address them</li>
                    <li>Best practices for implementation</li>
                </ul>
                
                <h4>Important Details</h4>
                <p>Pay special attention to:</p>
                <ul>
                    <li>The relationship between different concepts</li>
                    <li>Key terminology and definitions</li>
                    <li>Step-by-step processes or methodologies</li>
                    <li>Examples that illustrate the concepts</li>
                </ul>
                
                <h4>Study Tips</h4>
                <p>To maximize learning from this resource:</p>
                <ul>
                    <li>Review the material multiple times</li>
                    <li>Take notes on key points</li>
                    <li>Practice applying the concepts</li>
                    <li>Connect new information to what you already know</li>
                </ul>
            `
        };
    }

    async extractKeywords(resource) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        
        const baseKeywords = ['learning', 'concepts', 'application', 'principles', 'methods', 'understanding', 'skills'];
        const typeKeywords = {
            'video': ['tutorial', 'lecture', 'demonstration', 'explanation', 'visual learning'],
            'reading': ['article', 'text', 'analysis', 'interpretation', 'comprehension'],
            'practice': ['exercises', 'problems', 'solutions', 'practice', 'hands-on'],
            'pdf': ['document', 'reference', 'guide', 'manual', 'download']
        };
        
        const keywords = [...baseKeywords, ...(typeKeywords[resource.type] || [])];
        return keywords.slice(0, 8);
    }
}

const aiService = new AIService();

// NEW: Chat bot responses
class StudyAssistant {
    getResponse(message) {
        const lowerMessage = message.toLowerCase();
        
        if (lowerMessage.includes('hello') || lowerMessage.includes('hi') || lowerMessage.includes('hey')) {
            return "Hello! I'm your Study Assistant. How can I help you with your learning today?";
        }
        
        if (lowerMessage.includes('help') || lowerMessage.includes('what can you do')) {
            return "I can help you organize your study materials, track progress, and suggest learning strategies. You can ask me about study techniques, time management, or how to use this platform effectively.";
        }
        
        if (lowerMessage.includes('tip') || lowerMessage.includes('advice') || lowerMessage.includes('study technique')) {
            return "Try the Pomodoro technique: 25 minutes focused study, 5 minutes break. Create a dedicated study space free from distractions. Review your notes within 24 hours to improve retention.";
        }
        
        if (lowerMessage.includes('motivat') || lowerMessage.includes('encourag') || lowerMessage.includes('stuck')) {
            return "Every expert was once a beginner. Keep going! Progress is progress, no matter how small. Celebrate your wins!";
        }
        
        if (lowerMessage.includes('pdf') || lowerMessage.includes('document') || lowerMessage.includes('upload')) {
            return "You can upload PDF documents to your study boards. Just select 'PDF Document' as the resource type and upload your file. You can track your progress through PDFs just like other resources.";
        }
        
        if (lowerMessage.includes('share') || lowerMessage.includes('collaborat') || lowerMessage.includes('invite')) {
            return "You can share your study boards with classmates. Generate a share link with view-only or edit permissions to collaborate on learning materials.";
        }
        
        if (lowerMessage.includes('ai') || lowerMessage.includes('summary') || lowerMessage.includes('flashcard') || lowerMessage.includes('note')) {
            return "I can help generate summaries, flashcards, notes, and keywords for your study resources using AI. Try the AI-powered tools to enhance your learning experience!";
        }
        
        if (lowerMessage.includes('board') || lowerMessage.includes('organize')) {
            return "You can create study boards to organize different subjects. Each board can contain videos, readings, practice problems, and PDFs with progress tracking.";
        }
        
        if (lowerMessage.includes('progress') || lowerMessage.includes('track')) {
            return "Track your learning progress by marking resources as 'To Do', 'In Progress', or 'Completed'. The progress bars help visualize your advancement.";
        }
        
        return "I'm your Study Assistant. I can help you with study tips, organization advice, and answer questions about using StudyBoard. What would you like to know?";
    }
}

const studyAssistant = new StudyAssistant();

// Auth Routes (unchanged)
app.post('/api/auth/register', async (req, res) => {
    try {
        const { firstName, lastName, username, email, password } = req.body;

        if (!firstName || !lastName || !username || !email || !password) {
            return res.status(400).json({ 
                success: false, 
                message: 'All fields are required' 
            });
        }

        const existingUser = await User.findOne({
            $or: [{ email }, { username }]
        });

        if (existingUser) {
            return res.status(400).json({
                success: false,
                message: 'User with this email or username already exists'
            });
        }

        const saltRounds = 10;
        const hashedPassword = await bcrypt.hash(password, saltRounds);

        const user = new User({
            firstName,
            lastName,
            username,
            email,
            password: hashedPassword
        });

        await user.save();

        const token = jwt.sign(
            { userId: user._id, email: user.email },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.status(201).json({
            success: true,
            message: 'Registration successful',
            data: {
                token,
                user: {
                    _id: user._id,
                    firstName: user.firstName,
                    lastName: user.lastName,
                    username: user.username,
                    email: user.email
                }
            }
        });

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error during registration'
        });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: 'Email and password are required'
            });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'Invalid email or password'
            });
        }

        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({
                success: false,
                message: 'Invalid email or password'
            });
        }

        const token = jwt.sign(
            { userId: user._id, email: user.email },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            success: true,
            message: 'Login successful',
            data: {
                token,
                user: {
                    _id: user._id,
                    firstName: user.firstName,
                    lastName: user.lastName,
                    username: user.username,
                    email: user.email
                }
            }
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error during login'
        });
    }
});

app.get('/api/auth/me', authenticateToken, (req, res) => {
    res.json({
        success: true,
        data: {
            user: {
                _id: req.user._id,
                firstName: req.user.firstName,
                lastName: req.user.lastName,
                username: req.user.username,
                email: req.user.email
            }
        }
    });
});

// Board Routes (unchanged)
app.get('/api/boards', authenticateToken, async (req, res) => {
    try {
        const boards = await Board.find({ userId: req.user._id }).sort({ createdAt: -1 });

        const sharedBoards = await SharedBoard.find({ userId: req.user._id })
            .populate('originalBoardId')
            .exec();

        const sharedBoardsData = sharedBoards.map(sb => ({
            _id: sb.originalBoardId._id,
            name: sb.originalBoardId.name,
            description: sb.originalBoardId.description,
            progress: sb.originalBoardId.progress,
            userId: sb.userId,
            ownerId: sb.ownerId,
            permission: sb.permission,
            isShared: true,
            createdAt: sb.originalBoardId.createdAt,
            updatedAt: sb.originalBoardId.updatedAt
        }));

        res.json({
            success: true,
            data: {
                boards,
                sharedBoards: sharedBoardsData
            }
        });

    } catch (error) {
        console.error('Get boards error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch boards'
        });
    }
});

app.post('/api/boards', authenticateToken, async (req, res) => {
    try {
        const { name, description } = req.body;

        if (!name) {
            return res.status(400).json({
                success: false,
                message: 'Board name is required'
            });
        }

        const board = new Board({
            name,
            description: description || '',
            userId: req.user._id,
            owner: req.user._id
        });

        await board.save();

        res.status(201).json({
            success: true,
            message: 'Board created successfully',
            data: { board }
        });

    } catch (error) {
        console.error('Create board error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create board'
        });
    }
});

app.get('/api/boards/:id', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const board = await Board.findOne({ _id: id, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: id, 
            userId: req.user._id 
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this board'
            });
        }

        const boardData = board || await Board.findById(id);

        res.json({
            success: true,
            data: { board: boardData }
        });

    } catch (error) {
        console.error('Get board error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch board'
        });
    }
});

app.put('/api/boards/:id', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;
        const { name, description } = req.body;

        const board = await Board.findOne({ _id: id, userId: req.user._id });
        if (!board) {
            return res.status(404).json({
                success: false,
                message: 'Board not found'
            });
        }

        board.name = name || board.name;
        board.description = description || board.description;
        board.updatedAt = new Date();

        await board.save();

        res.json({
            success: true,
            message: 'Board updated successfully',
            data: { board }
        });

    } catch (error) {
        console.error('Update board error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update board'
        });
    }
});

app.delete('/api/boards/:id', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const board = await Board.findOne({ _id: id, userId: req.user._id });
        if (!board) {
            return res.status(404).json({
                success: false,
                message: 'Board not found'
            });
        }

        await Resource.deleteMany({ boardId: id });
        await Share.deleteMany({ boardId: id });
        await SharedBoard.deleteMany({ originalBoardId: id });
        await Board.findByIdAndDelete(id);

        res.json({
            success: true,
            message: 'Board deleted successfully'
        });

    } catch (error) {
        console.error('Delete board error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to delete board'
        });
    }
});

// UPDATED Resource Routes with tags and preview support
app.get('/api/boards/:boardId/resources', authenticateToken, async (req, res) => {
    try {
        const { boardId } = req.params;

        const board = await Board.findOne({ _id: boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: boardId, 
            userId: req.user._id 
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this board'
            });
        }

        const resources = await Resource.find({ boardId }).sort({ createdAt: -1 });

        res.json({
            success: true,
            data: { resources }
        });

    } catch (error) {
        console.error('Get resources error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch resources'
        });
    }
});

// CREATE resource - UPDATED with tags and preview
app.post('/api/resources/:boardId', authenticateToken, upload.single('pdfFile'), async (req, res) => {
    try {
        const { boardId } = req.params;
        const { title, type, url, status, progress, tags, preview } = req.body;

        const board = await Board.findOne({ _id: boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: boardId, 
            userId: req.user._id,
            permission: 'edit'
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Edit access denied to this board'
            });
        }

        if (!title || !type) {
            return res.status(400).json({
                success: false,
                message: 'Title and type are required'
            });
        }

        let resourceData = {
            title,
            type,
            url: type !== 'pdf' ? (url || '') : '#',
            status: status || 'todo',
            progress: parseInt(progress) || 0,
            boardId,
            userId: req.user._id
        };

        // Add tags if provided
        if (tags) {
            try {
                resourceData.tags = JSON.parse(tags);
            } catch (e) {
                resourceData.tags = Array.isArray(tags) ? tags : [tags];
            }
        }

        // Add preview data if provided
        if (preview) {
            try {
                resourceData.preview = JSON.parse(preview);
            } catch (e) {
                resourceData.preview = preview;
            }
        }

        if (type === 'pdf' && req.file) {
            resourceData.fileName = req.file.originalname;
            resourceData.fileSize = formatFileSize(req.file.size);
            resourceData.filePath = req.file.path;
        } else if (type === 'pdf' && !req.file) {
            return res.status(400).json({
                success: false,
                message: 'PDF file is required for PDF resources'
            });
        }

        const resource = new Resource(resourceData);
        await resource.save();

        await updateBoardProgress(boardId);

        res.status(201).json({
            success: true,
            message: 'Resource created successfully',
            data: { resource }
        });

    } catch (error) {
        console.error('Create resource error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create resource'
        });
    }
});

// GET single resource
app.get('/api/resources/:id', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const resource = await Resource.findById(id);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        res.json({
            success: true,
            data: { resource }
        });

    } catch (error) {
        console.error('Get resource error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch resource'
        });
    }
});

// UPDATE resource - UPDATED with tags and preview
app.put('/api/resources/:id', authenticateToken, upload.single('pdfFile'), async (req, res) => {
    try {
        const { id } = req.params;
        const { title, type, url, status, progress, tags, preview } = req.body;

        const resource = await Resource.findById(id);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id,
            permission: 'edit'
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Edit access denied to this resource'
            });
        }

        resource.title = title || resource.title;
        resource.type = type || resource.type;
        resource.status = status || resource.status;
        resource.progress = parseInt(progress) || resource.progress;

        // Update tags if provided
        if (tags) {
            try {
                resource.tags = JSON.parse(tags);
            } catch (e) {
                resource.tags = Array.isArray(tags) ? tags : [tags];
            }
        }

        // Update preview if provided
        if (preview) {
            try {
                resource.preview = JSON.parse(preview);
            } catch (e) {
                resource.preview = preview;
            }
        }

        if (type !== 'pdf') {
            resource.url = url || resource.url;
            if (resource.filePath && fs.existsSync(resource.filePath)) {
                fs.unlinkSync(resource.filePath);
            }
            resource.fileName = '';
            resource.fileSize = '';
            resource.filePath = '';
        } else if (req.file) {
            if (resource.filePath && fs.existsSync(resource.filePath)) {
                fs.unlinkSync(resource.filePath);
            }
            resource.fileName = req.file.originalname;
            resource.fileSize = formatFileSize(req.file.size);
            resource.filePath = req.file.path;
            resource.url = '#';
        }

        await resource.save();
        await updateBoardProgress(resource.boardId);

        res.json({
            success: true,
            message: 'Resource updated successfully',
            data: { resource }
        });

    } catch (error) {
        console.error('Update resource error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update resource'
        });
    }
});

// DELETE resource
app.delete('/api/resources/:id', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const resource = await Resource.findById(id);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id,
            permission: 'edit'
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Edit access denied to this resource'
            });
        }

        if (resource.filePath && fs.existsSync(resource.filePath)) {
            fs.unlinkSync(resource.filePath);
        }

        const boardId = resource.boardId;
        await Resource.findByIdAndDelete(id);
        await updateBoardProgress(boardId);

        res.json({
            success: true,
            message: 'Resource deleted successfully'
        });

    } catch (error) {
        console.error('Delete resource error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to delete resource'
        });
    }
});

// NEW: Search Resources endpoint
app.get('/api/resources/search', authenticateToken, async (req, res) => {
    try {
        const { q, type, status, tags, boardId } = req.query;
        
        let query = { userId: req.user._id };
        
        // Text search across multiple fields
        if (q) {
            query.$or = [
                { title: { $regex: q, $options: 'i' } },
                { description: { $regex: q, $options: 'i' } },
                { tags: { $in: [new RegExp(q, 'i')] } }
            ];
        }
        
        // Filter by type
        if (type && type !== 'all') {
            query.type = type;
        }
        
        // Filter by status
        if (status && status !== 'all') {
            query.status = status;
        }
        
        // Filter by tags
        if (tags) {
            const tagArray = Array.isArray(tags) ? tags : [tags];
            query.tags = { $in: tagArray.map(tag => new RegExp(tag, 'i')) };
        }
        
        // Filter by board
        if (boardId) {
            query.boardId = boardId;
        }
        
        const resources = await Resource.find(query)
            .populate('boardId', 'name')
            .sort({ createdAt: -1 });
        
        res.json({
            success: true,
            data: {
                resources,
                count: resources.length
            }
        });
        
    } catch (error) {
        console.error('Search resources error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to search resources'
        });
    }
});

// NEW: Get all tags for user
app.get('/api/tags', authenticateToken, async (req, res) => {
    try {
        const resources = await Resource.find({ userId: req.user._id });
        const allTags = new Set();
        
        resources.forEach(resource => {
            if (resource.tags && Array.isArray(resource.tags)) {
                resource.tags.forEach(tag => {
                    allTags.add(tag);
                });
            }
        });
        
        res.json({
            success: true,
            data: {
                tags: Array.from(allTags)
            }
        });
        
    } catch (error) {
        console.error('Get tags error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch tags'
        });
    }
});

// PDF Download endpoint
app.get('/api/resources/:id/download', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const resource = await Resource.findById(id);
        if (!resource || resource.type !== 'pdf') {
            return res.status(404).json({
                success: false,
                message: 'PDF resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        if (!resource.filePath || !fs.existsSync(resource.filePath)) {
            return res.status(404).json({
                success: false,
                message: 'PDF file not found'
            });
        }

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="${resource.fileName}"`);
        
        const fileStream = fs.createReadStream(resource.filePath);
        fileStream.pipe(res);

    } catch (error) {
        console.error('Download PDF error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to download PDF'
        });
    }
});

// PDF View endpoint
app.get('/api/resources/:id/view', authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;

        const resource = await Resource.findById(id);
        if (!resource || resource.type !== 'pdf') {
            return res.status(404).json({
                success: false,
                message: 'PDF resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        if (!resource.filePath || !fs.existsSync(resource.filePath)) {
            return res.status(404).json({
                success: false,
                message: 'PDF file not found'
            });
        }

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `inline; filename="${resource.fileName}"`);
        
        const fileStream = fs.createReadStream(resource.filePath);
        fileStream.pipe(res);

    } catch (error) {
        console.error('View PDF error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to view PDF'
        });
    }
});

// NEW: AI Features Routes
app.post('/api/ai/summary/:resourceId', authenticateToken, async (req, res) => {
    try {
        const { resourceId } = req.params;

        const resource = await Resource.findById(resourceId);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        // Check access
        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        const summary = await aiService.generateSummary(resource);

        // Save to database
        const aiContent = new AIContent({
            resourceId,
            type: 'summary',
            content: summary
        });
        await aiContent.save();

        res.json({
            success: true,
            data: {
                summary
            }
        });

    } catch (error) {
        console.error('Generate summary error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to generate summary'
        });
    }
});

app.post('/api/ai/flashcards/:resourceId', authenticateToken, async (req, res) => {
    try {
        const { resourceId } = req.params;

        const resource = await Resource.findById(resourceId);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        const flashcards = await aiService.generateFlashcards(resource);

        const aiContent = new AIContent({
            resourceId,
            type: 'flashcards',
            content: { flashcards }
        });
        await aiContent.save();

        res.json({
            success: true,
            data: {
                flashcards
            }
        });

    } catch (error) {
        console.error('Generate flashcards error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to generate flashcards'
        });
    }
});

app.post('/api/ai/notes/:resourceId', authenticateToken, async (req, res) => {
    try {
        const { resourceId } = req.params;

        const resource = await Resource.findById(resourceId);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        const notes = await aiService.generateNotes(resource);

        const aiContent = new AIContent({
            resourceId,
            type: 'notes',
            content: notes
        });
        await aiContent.save();

        res.json({
            success: true,
            data: {
                notes
            }
        });

    } catch (error) {
        console.error('Generate notes error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to generate notes'
        });
    }
});

app.post('/api/ai/keywords/:resourceId', authenticateToken, async (req, res) => {
    try {
        const { resourceId } = req.params;

        const resource = await Resource.findById(resourceId);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        const keywords = await aiService.extractKeywords(resource);

        const aiContent = new AIContent({
            resourceId,
            type: 'keywords',
            content: { keywords }
        });
        await aiContent.save();

        res.json({
            success: true,
            data: {
                keywords
            }
        });

    } catch (error) {
        console.error('Extract keywords error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to extract keywords'
        });
    }
});

// NEW: Get AI content for a resource
app.get('/api/ai/content/:resourceId', authenticateToken, async (req, res) => {
    try {
        const { resourceId } = req.params;
        const { type } = req.query;

        const resource = await Resource.findById(resourceId);
        if (!resource) {
            return res.status(404).json({
                success: false,
                message: 'Resource not found'
            });
        }

        const board = await Board.findOne({ _id: resource.boardId, userId: req.user._id });
        const sharedBoard = await SharedBoard.findOne({ 
            originalBoardId: resource.boardId, 
            userId: req.user._id
        });

        if (!board && !sharedBoard) {
            return res.status(403).json({
                success: false,
                message: 'Access denied to this resource'
            });
        }

        let query = { resourceId };
        if (type) {
            query.type = type;
        }

        const aiContents = await AIContent.find(query).sort({ createdAt: -1 });

        res.json({
            success: true,
            data: {
                contents: aiContents
            }
        });

    } catch (error) {
        console.error('Get AI content error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch AI content'
        });
    }
});

// UPDATED Chat Routes with persistence
app.post('/api/chat', authenticateToken, async (req, res) => {
    try {
        const { message } = req.body;

        if (!message) {
            return res.status(400).json({
                success: false,
                message: 'Message is required'
            });
        }

        const response = studyAssistant.getResponse(message);

        // Save chat message to database
        const chatMessage = new ChatMessage({
            userId: req.user._id,
            message,
            response
        });
        await chatMessage.save();

        res.json({
            success: true,
            data: {
                response
            }
        });

    } catch (error) {
        console.error('Chat error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to process chat message'
        });
    }
});

app.get('/api/chat/history', authenticateToken, async (req, res) => {
    try {
        const chatHistory = await ChatMessage.find({ userId: req.user._id })
            .sort({ timestamp: -1 })
            .limit(50);

        const history = chatHistory.map(chat => ({
            message: chat.message,
            response: chat.response,
            timestamp: chat.timestamp
        })).reverse(); // Reverse to show oldest first

        res.json({
            success: true,
            data: {
                history
            }
        });
    } catch (error) {
        console.error('Get chat history error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch chat history'
        });
    }
});

// NEW: Link Preview endpoint
app.post('/api/link-preview', authenticateToken, async (req, res) => {
    try {
        const { url } = req.body;

        if (!url) {
            return res.status(400).json({
                success: false,
                message: 'URL is required'
            });
        }

        // Simple mock preview - in production, you would use a real link preview service
        const mockPreview = {
            title: `Content from ${new URL(url).hostname}`,
            description: 'This is a preview of the linked content. The actual preview would be generated by a link preview service.',
            image: '',
            siteName: new URL(url).hostname.replace('www.', ''),
            url: url,
            type: 'website'
        };

        // For YouTube URLs, provide a better mock
        if (url.includes('youtube.com') || url.includes('youtu.be')) {
            mockPreview.title = 'YouTube Video';
            mockPreview.description = 'Educational video content on YouTube';
            mockPreview.type = 'video';
            mockPreview.siteName = 'YouTube';
        }

        res.json({
            success: true,
            data: {
                preview: mockPreview
            }
        });

    } catch (error) {
        console.error('Link preview error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to generate link preview'
        });
    }
});

// Sharing Routes (unchanged)
app.post('/api/boards/:boardId/share', authenticateToken, async (req, res) => {
    try {
        const { boardId } = req.params;
        const { permission = 'view' } = req.body;

        const board = await Board.findOne({ _id: boardId, userId: req.user._id });
        if (!board) {
            return res.status(403).json({
                success: false,
                message: 'Only board owner can share the board'
            });
        }

        const token = generateShareToken();

        const share = new Share({
            token,
            boardId,
            ownerId: req.user._id,
            permission,
            expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
        });

        await share.save();

        board.isShared = true;
        await board.save();

        const shareUrl = `${req.protocol}://${req.get('host')}/share/${token}`;

        res.json({
            success: true,
            message: 'Share link created successfully',
            data: {
                shareUrl,
                shareToken: token,
                permission
            }
        });

    } catch (error) {
        console.error('Create share error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create share link'
        });
    }
});

app.get('/api/share/:token', async (req, res) => {
    try {
        const { token } = req.params;

        const share = await Share.findOne({ 
            token, 
            isActive: true,
            expiresAt: { $gt: new Date() }
        }).populate('boardId').populate('ownerId', 'firstName lastName username email');

        if (!share) {
            return res.status(404).json({
                success: false,
                message: 'Invalid or expired share link'
            });
        }

        res.json({
            success: true,
            data: {
                board: share.boardId,
                permission: share.permission,
                owner: {
                    _id: share.ownerId._id,
                    name: `${share.ownerId.firstName} ${share.ownerId.lastName}`,
                    username: share.ownerId.username,
                    email: share.ownerId.email
                }
            }
        });

    } catch (error) {
        console.error('Get share error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to process share link'
        });
    }
});

app.post('/api/share/:token/accept', authenticateToken, async (req, res) => {
    try {
        const { token } = req.params;

        const share = await Share.findOne({ 
            token, 
            isActive: true,
            expiresAt: { $gt: new Date() }
        });

        if (!share) {
            return res.status(404).json({
                success: false,
                message: 'Invalid or expired share link'
            });
        }

        const existingSharedBoard = await SharedBoard.findOne({
            originalBoardId: share.boardId,
            userId: req.user._id
        });

        if (existingSharedBoard) {
            existingSharedBoard.permission = share.permission;
            await existingSharedBoard.save();
        } else {
            const sharedBoard = new SharedBoard({
                originalBoardId: share.boardId,
                userId: req.user._id,
                ownerId: share.ownerId,
                permission: share.permission
            });

            await sharedBoard.save();
        }

        res.json({
            success: true,
            message: 'Board added to your shared boards',
            data: {
                boardId: share.boardId,
                permission: share.permission
            }
        });

    } catch (error) {
        console.error('Accept share error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to accept share'
        });
    }
});

app.get('/api/boards/:boardId/collaborators', authenticateToken, async (req, res) => {
    try {
        const { boardId } = req.params;

        const board = await Board.findOne({ _id: boardId, userId: req.user._id });
        if (!board) {
            return res.status(403).json({
                success: false,
                message: 'Only board owner can view collaborators'
            });
        }

        const sharedBoards = await SharedBoard.find({ originalBoardId: boardId })
            .populate('userId', 'firstName lastName username email')
            .exec();

        const collaborators = sharedBoards.map(sb => ({
            userId: sb.userId._id,
            name: `${sb.userId.firstName} ${sb.userId.lastName}`,
            username: sb.userId.username,
            email: sb.userId.email,
            permission: sb.permission,
            avatar: `${sb.userId.firstName[0]}${sb.userId.lastName[0]}`.toUpperCase(),
            sharedAt: sb.sharedAt
        }));

        res.json({
            success: true,
            data: { collaborators }
        });

    } catch (error) {
        console.error('Get collaborators error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch collaborators'
        });
    }
});

app.delete('/api/boards/:boardId/collaborators/:userId', authenticateToken, async (req, res) => {
    try {
        const { boardId, userId } = req.params;

        const board = await Board.findOne({ _id: boardId, userId: req.user._id });
        if (!board) {
            return res.status(403).json({
                success: false,
                message: 'Only board owner can remove collaborators'
            });
        }

        await SharedBoard.findOneAndDelete({
            originalBoardId: boardId,
            userId: userId
        });

        res.json({
            success: true,
            message: 'Collaborator removed successfully'
        });

    } catch (error) {
        console.error('Remove collaborator error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to remove collaborator'
        });
    }
});

// Dashboard Stats Route
app.get('/api/dashboard/stats', authenticateToken, async (req, res) => {
    try {
        const ownBoardsCount = await Board.countDocuments({ userId: req.user._id });
        const sharedBoardsCount = await SharedBoard.countDocuments({ userId: req.user._id });

        const ownBoards = await Board.find({ userId: req.user._id });
        const ownBoardIds = ownBoards.map(board => board._id);
        
        const sharedBoards = await SharedBoard.find({ userId: req.user._id });
        const sharedBoardIds = sharedBoards.map(sb => sb.originalBoardId);

        const allBoardIds = [...ownBoardIds, ...sharedBoardIds];
        
        const totalResourcesCount = await Resource.countDocuments({ 
            boardId: { $in: allBoardIds } 
        });

        const completedResourcesCount = await Resource.countDocuments({ 
            boardId: { $in: allBoardIds },
            status: 'completed' 
        });

        const recentResources = await Resource.find({ 
            boardId: { $in: allBoardIds } 
        })
        .populate('boardId', 'name')
        .sort({ createdAt: -1 })
        .limit(5);

        const stats = {
            ownBoardsCount,
            sharedBoardsCount,
            totalResourcesCount,
            completedResourcesCount,
            progressPercentage: totalResourcesCount > 0 ? 
                Math.round((completedResourcesCount / totalResourcesCount) * 100) : 0,
            recentActivity: recentResources
        };

        res.json({
            success: true,
            data: stats
        });

    } catch (error) {
        console.error('Get dashboard stats error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch dashboard statistics'
        });
    }
});

// Serve uploaded files
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Serve frontend for share links
app.get('/share/:token', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Health check route
app.get('/api/health', (req, res) => {
    res.json({ 
        success: true,
        message: 'StudyBoard API is running',
        timestamp: new Date().toISOString(),
        environment: process.env.NODE_ENV || 'development'
    });
});

// Default route
app.get('/', (req, res) => {
    res.json({ 
        message: 'StudyBoard API Server',
        version: '1.0.0',
        status: 'Running',
        endpoints: {
            auth: '/api/auth/*',
            boards: '/api/boards/*',
            resources: '/api/resources/*',
            search: '/api/resources/search',
            tags: '/api/tags',
            ai: '/api/ai/*',
            chat: '/api/chat/*',
            share: '/api/share/*',
            dashboard: '/api/dashboard/*',
            health: '/api/health'
        }
    });
});

// Error handling middleware
app.use((error, req, res, next) => {
    console.error('Server error:', error);
    
    if (error instanceof multer.MulterError) {
        if (error.code === 'LIMIT_FILE_SIZE') {
            return res.status(400).json({
                success: false,
                message: 'File size too large. Maximum size is 10MB.'
            });
        }
    }
    
    res.status(500).json({
        success: false,
        message: 'Internal server error'
    });
});

// 404 handler
app.use('*', (req, res) => {
    res.status(404).json({
        success: false,
        message: 'Endpoint not found'
    });
});

// Start server
app.listen(PORT, () => {
    console.log(`🚀 StudyBoard server running on port ${PORT}`);
    console.log(`📊 Environment: ${process.env.NODE_ENV || 'development'}`);
    console.log(`🔗 API Base URL: http://localhost:${PORT}/api`);
    console.log(`📁 Uploads directory: ${uploadsDir}`);
    console.log(`🗄️  MongoDB: ${process.env.MONGODB_URI || 'mongodb://localhost:27017/studyboard'}`);
    console.log(`💡 Health check: http://localhost:${PORT}/api/health`);
});

module.exports = app;