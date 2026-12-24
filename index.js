/**
 * CaterPro — Catering Service Management Platform (Server)
 * ---------------------------------------------------------
 * Complete single-file Express API:
 *  - BetterAuth (MongoDB adapter) + JWT/JWKS verification + RBAC
 *  - Catering packages, embedded menu items, categories & managers
 *  - Booking request -> accept/reject -> progress -> completed -> pay-after-service
 *  - SSLCommerz payment initiation, server-side verification, IPN and callbacks
 *  - Gemini powered CaterPro AI Assistant grounded in live package data
 *  - Reviews, wishlist, notifications, reports, PDF quotation, uploads, email
 *
 * All server logic lives in this file by design. See README.md for the API map
 * and .env.example for every environment variable.
 */

import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import multer from 'multer';
import nodemailer from 'nodemailer';
import PDFDocument from 'pdfkit';
import { v2 as cloudinary } from 'cloudinary';
import { MongoClient, ObjectId } from 'mongodb';
import { betterAuth } from 'better-auth';
import { toNodeHandler } from 'better-auth/node';
import { mongodbAdapter } from '@better-auth/mongo-adapter';
import { jwt } from 'better-auth/plugins';
import { createAuthMiddleware, APIError as BetterAuthAPIError } from 'better-auth/api';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/* ============================================================================
 * 1. CONFIGURATION (all secrets come from environment variables)
 * ========================================================================== */

function normalizeOrigin(value) {
  return String(value || '').trim().replace(/\/+$/, '');
}

function assertHttpUrl(value, name) {
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('protocol');
    return value;
  } catch {
    throw new Error(`${name} must be a valid http(s) URL.`);
  }
}

const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PRODUCTION = NODE_ENV === 'production';
const PORT = Number(process.env.PORT || 5000);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535.');
}

const MONGODB_URI = String(process.env.MONGODB_URI || '').trim();
if (!MONGODB_URI) throw new Error('Missing required environment variable: MONGODB_URI');

const BETTER_AUTH_SECRET = String(process.env.BETTER_AUTH_SECRET || '').trim();
if (BETTER_AUTH_SECRET.length < 32) {
  throw new Error('BETTER_AUTH_SECRET is required and must be at least 32 characters long.');
}

let APP_URL = normalizeOrigin(process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`);
// Be forgiving if someone pastes ".../api/auth" as the auth URL.
if (APP_URL.endsWith('/api/auth')) {
  console.warn('[config] BETTER_AUTH_URL should be the server origin (without /api/auth). Normalizing it.');
  APP_URL = APP_URL.slice(0, -'/api/auth'.length);
}
assertHttpUrl(APP_URL, 'BETTER_AUTH_URL');

const SERVER_URL = assertHttpUrl(normalizeOrigin(process.env.SERVER_URL || APP_URL), 'SERVER_URL');
const APP_IS_HTTPS = APP_URL.startsWith('https://');

const PRIMARY_CLIENT_URL = normalizeOrigin(
  process.env.CLIENT_URL || (IS_PRODUCTION ? '' : 'http://localhost:3000'),
);
if (!PRIMARY_CLIENT_URL) throw new Error('Missing required environment variable: CLIENT_URL');
assertHttpUrl(PRIMARY_CLIENT_URL, 'CLIENT_URL');

const EXTRA_CLIENT_URLS = String(process.env.CLIENT_URLS || '')
  .split(',')
  .map((v) => normalizeOrigin(v))
  .filter(Boolean);
for (const origin of EXTRA_CLIENT_URLS) assertHttpUrl(origin, 'CLIENT_URLS');

const CLIENT_ORIGINS = new Set([
  PRIMARY_CLIENT_URL,
  ...EXTRA_CLIENT_URLS,
  ...(IS_PRODUCTION ? [] : ['http://localhost:3000', 'http://127.0.0.1:3000']),
]);

const TRUST_PROXY_HOPS = Number(process.env.TRUST_PROXY_HOPS ?? 1);
const DISABLE_RATE_LIMIT = String(process.env.DISABLE_RATE_LIMIT || '').toLowerCase() === 'true';

const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// Admin seed (optional but recommended: creates the first admin safely).
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '');
const ADMIN_NAME = String(process.env.ADMIN_NAME || 'CaterPro Admin').trim() || 'CaterPro Admin';

// Google OAuth (optional).
const GOOGLE_CLIENT_ID = String(process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = String(process.env.GOOGLE_CLIENT_SECRET || '').trim();
const GOOGLE_ENABLED = Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);

// JWT plugin options.
const JWT_EXPIRATION = String(process.env.JWT_EXPIRATION || '15m').trim();

// SSLCommerz payment gateway.
const SSL_STORE_ID = String(process.env.SSLCOMMERZ_STORE_ID || '').trim();
const SSL_STORE_PASSWORD = String(process.env.SSLCOMMERZ_STORE_PASSWORD || '').trim();
const SSL_SANDBOX = String(process.env.SSLCOMMERZ_IS_SANDBOX ?? 'true').toLowerCase() !== 'false';
const SSL_BASE_URL = normalizeOrigin(
  process.env.SSLCOMMERZ_BASE_URL || (SSL_SANDBOX ? 'https://sandbox.sslcommerz.com' : 'https://securepay.sslcommerz.com'),
);
const PAYMENT_CONFIGURED = Boolean(SSL_STORE_ID && SSL_STORE_PASSWORD);
const PAYMENT_SESSION_MINUTES = Math.max(5, Number(process.env.PAYMENT_SESSION_MINUTES || 30));
const PAYMENT_SUCCESS_REDIRECT = normalizeOrigin(process.env.PAYMENT_SUCCESS_REDIRECT_URL || `${PRIMARY_CLIENT_URL}/payment/success`);
const PAYMENT_FAIL_REDIRECT = normalizeOrigin(process.env.PAYMENT_FAIL_REDIRECT_URL || `${PRIMARY_CLIENT_URL}/payment/failed`);
const PAYMENT_CANCEL_REDIRECT = normalizeOrigin(process.env.PAYMENT_CANCEL_REDIRECT_URL || `${PRIMARY_CLIENT_URL}/payment/cancel`);

// Gemini AI.
const GEMINI_API_KEY = String(process.env.GEMINI_API_KEY || '').trim();
const GEMINI_MODEL = (String(process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim().replace(/[^a-zA-Z0-9._-]/g, '')) || 'gemini-2.5-flash';
// Advanced / testing override. Leave unset to use Google's official Generative Language API.
const GEMINI_API_BASE_URL = normalizeOrigin(process.env.GEMINI_API_BASE_URL || 'https://generativelanguage.googleapis.com');

// Cloudinary image hosting (optional; local /uploads is used as fallback).
const CLOUDINARY_CLOUD_NAME = String(process.env.CLOUDINARY_CLOUD_NAME || '').trim();
const CLOUDINARY_API_KEY = String(process.env.CLOUDINARY_API_KEY || '').trim();
const CLOUDINARY_API_SECRET = String(process.env.CLOUDINARY_API_SECRET || '').trim();
const CLOUDINARY_ENABLED = Boolean(CLOUDINARY_CLOUD_NAME && CLOUDINARY_API_KEY && CLOUDINARY_API_SECRET);
if (CLOUDINARY_ENABLED) {
  cloudinary.config({
    cloud_name: CLOUDINARY_CLOUD_NAME,
    api_key: CLOUDINARY_API_KEY,
    api_secret: CLOUDINARY_API_SECRET,
    secure: true,
  });
}

// SMTP email notifications (optional).
const SMTP_HOST = String(process.env.SMTP_HOST || '').trim();
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_SECURE = String(process.env.SMTP_SECURE || '').toLowerCase() === 'true' || SMTP_PORT === 465;
const SMTP_USER = String(process.env.SMTP_USER || '').trim();
const SMTP_PASS = String(process.env.SMTP_PASS || '');
const MAIL_FROM = String(process.env.MAIL_FROM || 'CaterPro <no-reply@caterpro.local>').trim();
const SMTP_ENABLED = Boolean(SMTP_HOST && MAIL_FROM);

/* ============================================================================
 * 2. DATABASE CONNECTION & COLLECTIONS
 * ========================================================================== */

const mongoClient = new MongoClient(MONGODB_URI, {
  maxPoolSize: 20,
  minPoolSize: 0,
  serverSelectionTimeoutMS: 15000,
  retryWrites: true,
});

try {
  await mongoClient.connect();
} catch (error) {
  console.error('[startup] Could not connect to MongoDB:', error.message);
  process.exit(1);
}

const db = process.env.MONGODB_DB_NAME ? mongoClient.db(process.env.MONGODB_DB_NAME) : mongoClient.db();
await db.command({ ping: 1 });

// BetterAuth collections (singular names are BetterAuth's defaults).
const users = db.collection('user');
const sessions = db.collection('session');
const accounts = db.collection('account');
const verifications = db.collection('verification');
// Application collections.
const managers = db.collection('managers');
const categories = db.collection('categories');
const packagesCol = db.collection('packages');
const bookingsCol = db.collection('bookings');
const transactionsCol = db.collection('transactions');
const reviewsCol = db.collection('reviews');
const wishlistsCol = db.collection('wishlists');
const notificationsCol = db.collection('notifications');
const applicationsCol = db.collection('managerApplications');
const reportsCol = db.collection('bookingReports');

/* ============================================================================
 * 3. CONSTANTS, ERRORS & SMALL UTILITIES
 * ========================================================================== */

const ROLES = Object.freeze({ CUSTOMER: 'customer', MANAGER: 'manager', ADMIN: 'admin' });
const ALL_ROLES = Object.values(ROLES);
const MENU_CATEGORIES = ['Appetizer', 'Main Course', 'Dessert', 'Beverage', 'Snacks', 'Others'];
const PACKAGE_SORTS = ['newest', 'price_asc', 'price_desc', 'name_asc'];
const ADMIN_PACKAGE_SORTS = [...PACKAGE_SORTS, 'price_asc'];
const BOOKING_SORTS = ['newest', 'oldest', 'event_date_asc', 'event_date_desc', 'amount_desc'];
const TRANSACTION_SORTS = ['newest', 'oldest', 'amount_desc', 'amount_asc'];
const ACTIVE_BOOKING_STATUSES = ['Pending', 'Confirmed', 'Preparation', 'In Progress'];
const CONFIRMED_LIKE_STATUSES = ['Confirmed', 'Preparation', 'In Progress', 'Completed'];
const ACCEPTED_EVENT_STATUSES = ['Confirmed', 'Preparation', 'In Progress', 'Completed'];
const BOOKING_STATUSES = ['Pending', 'Confirmed', 'Preparation', 'In Progress', 'Completed', 'Rejected', 'Cancelled'];
const PAYMENT_STATUSES = ['Unpaid', 'Pending', 'Paid', 'Failed', 'Refunded'];
// Booking paymentStatus values for a Completed booking that still owes money
// (Refunded payments are never payable again online).
const AWAITING_PAYMENT_STATUSES = ['Unpaid', 'Pending', 'Failed'];
const TRANSACTION_STATUSES = ['Pending', 'Paid', 'Failed', 'Cancelled', 'Refunded'];
const NEXT_EVENT_STATUS = Object.freeze({
  Confirmed: 'Preparation',
  Preparation: 'In Progress',
  'In Progress': 'Completed',
});
const PASSWORD_POLICY_MESSAGE = 'Password must be 8-128 characters long and include at least one uppercase letter, one lowercase letter, and one number.';

class ApiError extends Error {
  constructor(status, message, errors = undefined) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    if (errors) this.errors = errors;
  }
}

const asyncNoop = () => {};

function ok(res, data, status = 200, meta = undefined) {
  const payload = { success: true, data };
  if (meta !== undefined) payload.meta = meta;
  return res.status(status).json(payload);
}

function roundMoney(value) {
  return Math.round((Number(value) + Number.EPSILON) * 100) / 100;
}

function roundRating(value) {
  return Math.round((Number(value) + Number.EPSILON) * 10) / 10;
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function slugify(value) {
  return String(value)
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 70);
}

function isStrongPassword(password) {
  if (typeof password !== 'string') return false;
  if (password.length < 8 || password.length > 128) return false;
  return /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
}

function toObjectId(value, label = 'id') {
  if (typeof value !== 'string' || !/^[a-f\d]{24}$/i.test(value)) {
    throw new ApiError(400, `Invalid ${label}.`);
  }
  return new ObjectId(value);
}

function safeId(value) {
  if (!value) return null;
  if (typeof value === 'string') return value;
  if (typeof value.toString === 'function') return value.toString();
  return null;
}

function monthKey(date) {
  return new Date(date).toISOString().slice(0, 7);
}

function lastNMonthKeys(count = 12) {
  const now = new Date();
  const keys = [];
  for (let i = count - 1; i >= 0; i -= 1) {
    keys.push(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1)).toISOString().slice(0, 7));
  }
  return keys;
}

function formatZodIssues(issues) {
  return issues.map((issue) => ({
    field: issue.path?.length ? issue.path.join('.') : 'body',
    message: issue.message,
  }));
}

function parse(schema, value) {
  const result = schema.safeParse(value);
  if (!result.success) {
    const errors = formatZodIssues(result.error.issues);
    throw new ApiError(400, errors[0]?.message ? `Validation failed: ${errors[0].message}` : 'Validation failed.', errors);
  }
  return result.data;
}

function paginationMeta(total, page, limit) {
  return {
    page,
    limit,
    total,
    totalPages: Math.max(Math.ceil(total / limit), 1),
    hasNextPage: page * limit < total,
    hasPrevPage: page > 1,
  };
}

function exactIdFilter(id) {
  // BetterAuth IDs are strings; app collection IDs are ObjectIds. This handles both safely.
  return id instanceof ObjectId ? id : String(id);
}

function optionObjectId(value, field) {
  if (value === null || value === undefined) return null;
  if (value === '') return null;
  if (value instanceof ObjectId) return value;
  if (typeof value === 'object' && value._id) return optionObjectId(value._id, field);
  if (typeof value === 'string' && /^[a-f\d]{24}$/i.test(value)) return new ObjectId(value);
  throw new ApiError(500, `Invalid stored reference for ${field || 'field'}.`);
}

/* ============================================================================
