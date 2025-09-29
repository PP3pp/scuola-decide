const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const app = express();

// ✅ MIDDLEWARE
app.use(cors({
    origin: ['https://la-tua-scuola-decide.onrender.com', 'http://localhost:3000'],
    credentials: true
}));
app.use(express.json());

// ✅ DATABASE CLOUD MONGODB
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb+srv://scuola-decide-user:scuoladecide2025@cluster0.xxxxx.mongodb.net/scuola-decide?retryWrites=true&w=majority';
mongoose.connect(MONGODB_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true
});

// ✅ MODELLO UTENTE
const userSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    displayName: { type: String, required: true },
    userClass: { type: String, required: true },
    avatar: String,
    createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);

// ✅ JWT SECRET (sicuro per produzione)
const JWT_SECRET = process.env.JWT_SECRET || 'scuola_decide_secret_key_2023';

// ✅ VERIFICA EMAIL MARCHESI EDUCATION
function isMarchesiEmail(email) {
    return email.endsWith('@marchesieducation.it');
}

// ✅ FORMATTA NOME
function formatDisplayName(emailPrefix) {
    return emailPrefix.split('.')
        .map(part => part.charAt(0).toUpperCase() + part.slice(1))
        .join(' ');
}

// 🔐 API REGISTRAZIONE
app.post('/api/register', async (req, res) => {
    try {
        const { email, password, userClass } = req.body;

        console.log('📧 Tentativo registrazione:', email);

        // ✅ VERIFICA EMAIL MARCHESI
        if (!isMarchesiEmail(email)) {
            return res.status(400).json({ 
                success: false, 
                message: 'Accesso consentito solo con email @marchesieducation.it' 
            });
        }

        // Verifica campi obbligatori
        if (!email || !password || !userClass) {
            return res.status(400).json({ 
                success: false, 
                message: 'Tutti i campi sono obbligatori' 
            });
        }

        // Verifica se l'utente esiste già
        const existingUser = await User.findOne({ email: email });
        if (existingUser) {
            return res.status(400).json({ 
                success: false, 
                message: 'Utente già registrato con questa email' 
            });
        }

        // Cripta la password
        const hashedPassword = await bcrypt.hash(password, 10);
        const displayName = formatDisplayName(email.split('@')[0]);

        // Crea nuovo utente
        const newUser = new User({
            email: email.toLowerCase(),
            password: hashedPassword,
            displayName: displayName,
            userClass: userClass,
            avatar: `https://ui-avatars.com/api/?name=${encodeURIComponent(displayName)}&background=6366f1&color=fff`
        });

        await newUser.save();
        console.log('✅ Nuovo utente registrato:', newUser.email);

        // Crea token JWT
        const token = jwt.sign(
            { 
                userId: newUser._id, 
                email: newUser.email
            }, 
            JWT_SECRET, 
            { expiresIn: '30d' }
        );

        res.json({
            success: true,
            message: 'Registrazione completata! Benvenuto in La Scuola Decide!',
            user: {
                id: newUser._id,
                email: newUser.email,
                displayName: newUser.displayName,
                userClass: newUser.userClass,
                avatar: newUser.avatar
            },
            token: token
        });

    } catch (error) {
        console.error('❌ Errore registrazione:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Errore durante la registrazione' 
        });
    }
});

// 🔐 API LOGIN
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        console.log('🔑 Tentativo login:', email);

        // ✅ VERIFICA EMAIL MARCHESI
        if (!isMarchesiEmail(email)) {
            return res.status(400).json({ 
                success: false, 
                message: 'Accesso consentito solo con email @marchesieducation.it' 
            });
        }

        // Cerca l'utente
        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(400).json({ 
                success: false, 
                message: 'Email o password errati' 
            });
        }

        // Verifica password
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(400).json({ 
                success: false, 
                message: 'Email o password errati' 
            });
        }

        console.log('✅ Login effettuato per:', user.email);

        // Crea token JWT
        const token = jwt.sign(
            { 
                userId: user._id, 
                email: user.email
            }, 
            JWT_SECRET, 
            { expiresIn: '30d' }
        );

        res.json({
            success: true,
            message: 'Login effettuato con successo!',
            user: {
                id: user._id,
                email: user.email,
                displayName: user.displayName,
                userClass: user.userClass,
                avatar: user.avatar
            },
            token: token
        });

    } catch (error) {
        console.error('❌ Errore login:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Errore durante il login' 
        });
    }
});

// 👤 API VERIFICA TOKEN
app.get('/api/me', async (req, res) => {
    try {
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];

        if (!token) {
            return res.status(401).json({ 
                success: false, 
                message: 'Token di autenticazione mancante' 
            });
        }

        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);

        if (!user) {
            return res.status(404).json({ 
                success: false, 
                message: 'Utente non trovato' 
            });
        }

        res.json({
            success: true,
            user: {
                id: user._id,
                email: user.email,
                displayName: user.displayName,
                userClass: user.userClass,
                avatar: user.avatar
            }
        });

    } catch (error) {
        console.error('❌ Errore verifica token:', error);
        res.status(401).json({ 
            success: false, 
            message: 'Token non valido' 
        });
    }
});

// 🏠 API HOME
app.get('/api', (req, res) => {
    res.json({ 
        success: true, 
        message: '🚀 Benvenuto in La Scuola Decide - Piattaforma Ufficiale!',
        version: '1.0.0',
        access: 'Riservato studenti @marchesieducation.it'
    });
});

// 🚀 AVVIA SERVER
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log('🎉 LA SCUOLA DECIDE - SERVER ONLINE!');
    console.log(`📍 Porta: ${PORT}`);
    console.log(`🌐 Accesso: https://la-tua-scuola-decide.onrender.com`);
    console.log(`📧 Email consentite: @marchesieducation.it`);
});