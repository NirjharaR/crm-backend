const express = require('express');
const cors = require('cors');
const leadController = require('./controllers/leadController');
const oppController = require('./controllers/opportunityController');
const authController = require('./controllers/authController');
const { authenticate } = require('./middleware/auth');

const app = express();

// Middleware
app.use(cors());
app.use(express.json());


// Health check endpoint for Render
app.get('/api/health', (req, res) => {
  res.status(200).json({ status: 'ok', message: 'Digital CRM API is running' });
});

// Authentication routes (no auth required)
app.post('/api/auth/login', authController.login);
app.post('/api/auth/signup', authController.signup);


// Leads routes - protected
app.get('/api/leads', authenticate, leadController.listLeads);
app.post('/api/leads', authenticate, leadController.createLead);
app.patch('/api/leads/:id', authenticate, leadController.updateLead);
app.delete('/api/leads/:id', authenticate, leadController.deleteLead);
app.post('/api/leads/:id/convert', authenticate, leadController.convertLead);

// Opportunities routes - protected
app.get('/api/opportunities', authenticate, oppController.listOpps);
app.patch('/api/opportunities/:id', authenticate, oppController.updateOpp);

module.exports = app;
