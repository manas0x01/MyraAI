// Express server for login/signup with MongoDB
require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');

const app = express();
app.use(bodyParser.json());
app.use(cors());

// MongoDB connection
const mongoUri = process.env.MONGODB_URI || 'mongodb://localhost:27017/myraai_users';
mongoose.connect(mongoUri, {
  useNewUrlParser: true,
  useUnifiedTopology: true
});

const UserSchema = new mongoose.Schema({
  firstName: String,
  lastName: String,
  username: { type: String, unique: true },
  email: { type: String, unique: true },
  password: String,
  agreeToTerms: Boolean,
  subscribeNewsletter: Boolean
});
const User = mongoose.model('User', UserSchema);

// Signup endpoint
app.post('/api/signup', async (req, res) => {
  const { firstName, lastName, username, email, password, confirmPassword, agreeToTerms, subscribeNewsletter } = req.body;
  if (!firstName || !lastName || !username || !email || !password || !confirmPassword || !agreeToTerms) {
    return res.json({ success: false, message: 'Missing required fields' });
  }
  if (password !== confirmPassword) {
    return res.json({ success: false, message: 'Passwords do not match' });
  }
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({
      firstName,
      lastName,
      username,
      email,
      password: hashedPassword,
      agreeToTerms,
      subscribeNewsletter
    });
    await user.save();
    res.json({ success: true });
  } catch (err) {
    if (err.code === 11000) {
      res.json({ success: false, message: 'Username or email already exists' });
    } else {
      res.json({ success: false, message: 'Signup error' });
    }
  }
});

// Login endpoint
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.json({ success: false, message: 'Missing fields' });
  const user = await User.findOne({ $or: [{ username }, { email: username }] });
  if (user && await bcrypt.compare(password, user.password)) {
    // Return user info except password
    const { password, ...userData } = user.toObject();
    res.json({ success: true, user: userData });
  } else {
    res.json({ success: false, message: 'Invalid credentials' });
  }
});

// Serve static files
app.use(express.static(path.join(__dirname)));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
