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
import { setServers as setDnsServers } from 'node:dns';
import { setServers as setDnsPromisesServers } from 'node:dns/promises';
import { isIP } from 'node:net';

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

// Optional local DNS troubleshooting for MongoDB Atlas SRV/TXT lookups. Some
// networks' default resolvers refuse Node's direct DNS queries (querySrv
// ECONNREFUSED); set MONGODB_DNS_SERVERS=8.8.8.8,1.1.1.1 to use public DNS.
const MONGODB_DNS_SERVERS = String(process.env.MONGODB_DNS_SERVERS || '')
  .split(',')
  .map((server) => server.trim())
  .filter(Boolean);
if (MONGODB_DNS_SERVERS.length) {
  const invalidDnsServers = MONGODB_DNS_SERVERS.filter((server) => !isIP(server));
  if (invalidDnsServers.length) {
    throw new Error('MONGODB_DNS_SERVERS must be a comma-separated list of DNS server IP addresses (e.g. 8.8.8.8,1.1.1.1).');
  }
  setDnsServers(MONGODB_DNS_SERVERS);
  // MongoDB's driver resolves SRV/TXT records via node:dns/promises, which keeps
  // a separate resolver list. Configure both so Atlas lookups use the same DNS.
  setDnsPromisesServers(MONGODB_DNS_SERVERS);
}

const BETTER_AUTH_SECRET = String(process.env.BETTER_AUTH_SECRET || '').trim();
if (BETTER_AUTH_SECRET.length < 32) {
  throw new Error('BETTER_AUTH_SECRET is required and must be at least 32 characters long.');
}

let APP_URL = normalizeOrigin(process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`);
// Be forgiving if someone pastes ".../api/auth" as the auth URL.
if (APP_URL.endsWith('/api/auth')) {
  console.warn('[config] BETTER_AUTH_URL should be an origin (without /api/auth). Normalizing it.');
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
const GEMINI_MODEL = (String(process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim().replace(/[^a-zA-Z0-9._-]/g, '')) || 'gemini-3.5-flash-lite';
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
const contactMessagesCol = db.collection('contactMessages');
const newsletterSubscribersCol = db.collection('newsletterSubscribers');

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
 * 4. ZOD SCHEMAS & QUERY HELPERS
 * ========================================================================== */

const emptyToUndefined = (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value);

const httpUrl = z
  .string()
  .trim()
  .max(2048, 'URL is too long')
  .refine((value) => {
    try {
      const parsed = new URL(value);
      return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
      return false;
    }
  }, 'Must be a valid http(s) URL');

const optionalUrl = z.preprocess(emptyToUndefined, httpUrl.optional());

const objectIdString = z
  .string()
  .trim()
  .regex(/^[a-f\d]{24}$/i, 'Invalid id');

const optionalQueryString = (max = 100) =>
  z.preprocess(emptyToUndefined, z.string().trim().max(max).optional());

const optionalQueryNumber = (schema) =>
  z.preprocess((value) => (value === '' || value === null || value === undefined ? undefined : value), schema.optional());

const pageSchema = z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(100000).default(1));
const limitSchema = (fallback = 12, max = 50) =>
  z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(max).default(fallback));

const eventDateString = z
  .string()
  .trim()
  .min(8, 'Event date is required')
  .max(40, 'Event date is invalid')
  .refine((value) => !Number.isNaN(Date.parse(value)), 'Event date is invalid')
  .refine((value) => {
    const date = new Date(value);
    const today = new Date();
    today.setUTCHours(0, 0, 0, 0);
    return date.getTime() >= today.getTime();
  }, 'Event date cannot be in the past')
  .refine((value) => {
    const date = new Date(value);
    const maxDate = new Date();
    maxDate.setUTCFullYear(maxDate.getUTCFullYear() + 5);
    return date.getTime() <= maxDate.getTime();
  }, 'Event date cannot be more than 5 years in the future');

const optionalDateQuery = z.preprocess(
  emptyToUndefined,
  z
    .string()
    .trim()
    .refine((value) => !Number.isNaN(Date.parse(value)), 'Invalid date filter')
    .optional(),
);

const menuItemSchema = z.object({
  name: z.string().trim().min(2, 'Menu item name is too short').max(100, 'Menu item name is too long'),
  description: z.string().trim().min(2, 'Menu item description is too short').max(400, 'Menu item description is too long'),
  category: z.enum(MENU_CATEGORIES, { message: `Menu category must be one of: ${MENU_CATEGORIES.join(', ')}` }),
  image: optionalUrl,
});

const menuItemsSchema = z
  .array(menuItemSchema)
  .min(1, 'At least one menu item is required')
  .max(50, 'A package can contain at most 50 menu items');

const packageBaseSchema = z.object({
  name: z.string().trim().min(3, 'Package name must be at least 3 characters').max(120, 'Package name is too long'),
  description: z.string().trim().min(10, 'Description must be at least 10 characters').max(2000, 'Description is too long'),
  categoryId: objectIdString,
  image: httpUrl,
  images: z.array(httpUrl).max(6, 'You can add at most 6 gallery images').optional(),
  pricePerPerson: z.coerce.number().finite().positive('Price per person must be greater than 0').max(1000000, 'Price per person is too high'),
  minGuests: z.coerce.number().int('Minimum guests must be a whole number').min(1, 'Minimum guests must be at least 1').max(100000, 'Minimum guests is too high'),
  menuItems: menuItemsSchema,
  additionalInfo: z.string().trim().max(1000, 'Additional information is too long').optional(),
  isPublished: z.boolean().optional(),
  isFeatured: z.boolean().optional(),
});

const packageCreateSchema = packageBaseSchema.extend({
  additionalInfo: z.string().trim().max(1000).optional().default(''),
  isPublished: z.boolean().optional().default(true),
  isFeatured: z.boolean().optional().default(false),
});

// Exclude menuItems minimum for PATCH (partial update).
const packageUpdateSchema = z.object({
  name: packageBaseSchema.shape.name.optional(),
  description: packageBaseSchema.shape.description.optional(),
  categoryId: objectIdString.optional(),
  image: httpUrl.optional(),
  images: z.array(httpUrl).max(6).optional(),
  pricePerPerson: packageBaseSchema.shape.pricePerPerson.optional(),
  minGuests: packageBaseSchema.shape.minGuests.optional(),
  menuItems: menuItemsSchema.optional(),
  additionalInfo: z.string().trim().max(1000).optional(),
  isPublished: z.boolean().optional(),
  isFeatured: z.boolean().optional(),
});

const packageVisibilitySchema = z.object({ isPublished: z.boolean() });

const bookingCreateSchema = z.object({
  packageId: objectIdString,
  eventType: z.string().trim().min(2, 'Event type is required').max(60, 'Event type is too long'),
  eventDate: eventDateString,
  eventLocation: z.string().trim().min(5, 'Event location must be at least 5 characters').max(300, 'Event location is too long'),
  guestCount: z.coerce.number().int('Guest count must be a whole number').min(1, 'Guest count must be at least 1').max(100000, 'Guest count is too high'),
  specialInstructions: z.string().trim().max(1000, 'Special instructions are too long').optional().default(''),
  contactPhone: z
    .string()
    .trim()
    .max(30)
    .refine((value) => value === '' || /^[0-9+\-\s()]{6,30}$/.test(value), 'Contact phone number is invalid')
    .optional()
    .default(''),
});

const bookingListQuerySchema = z.object({
  search: optionalQueryString(100),
  status: z.preprocess(emptyToUndefined, z.enum([...BOOKING_STATUSES, 'all']).optional()),
  paymentStatus: z.preprocess(emptyToUndefined, z.enum([...PAYMENT_STATUSES, 'all']).optional()),
  sort: z.preprocess(emptyToUndefined, z.enum(BOOKING_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const managerBookingListQuerySchema = bookingListQuerySchema;
const customerBookingListQuerySchema = bookingListQuerySchema;

const rejectBookingSchema = z.object({
  reason: z.string().trim().max(500, 'Reason is too long').optional().default(''),
});

const progressBookingSchema = z.object({
  status: z.enum(['Preparation', 'In Progress', 'Completed']),
});

const cancelBookingSchema = z.object({
  reason: z.string().trim().min(3, 'A reason is required').max(500, 'Reason is too long'),
});

const reviewCreateSchema = z.object({
  rating: z.coerce.number().int('Rating must be a whole number').min(1).max(5),
  comment: z.string().trim().min(2, 'Review comment is too short').max(1000, 'Review comment is too long'),
});

const reportCreateSchema = z.object({
  reason: z.string().trim().min(3, 'Reason is required').max(150, 'Reason is too long'),
  details: z.string().trim().min(5, 'Please provide more details').max(1500, 'Details are too long'),
});

const partnerApplicationSchema = z.object({
  businessName: z.string().trim().min(2, 'Business name is required').max(120),
  description: z.string().trim().min(10, 'Description must be at least 10 characters').max(1500),
  contactNumber: z.string().trim().regex(/^[0-9+\-\s()]{6,30}$/, 'Contact number is invalid'),
  address: z.string().trim().min(5, 'Address is required').max(300),
  businessImage: optionalUrl,
});

// Public Contact Us form (no account required).
const contactMessageSchema = z.object({
  name: z.string().trim().min(2, 'Name is too short').max(80, 'Name is too long'),
  email: z.string().trim().toLowerCase().email('A valid email is required').max(200),
  subject: z.string().trim().min(3, 'Subject is too short').max(120, 'Subject is too long').optional().default(''),
  message: z.string().trim().min(10, 'Message must be at least 10 characters').max(2000, 'Message is too long'),
});

// Footer newsletter subscription (UI-only requirement, stored for the admin).
const newsletterSubscribeSchema = z.object({
  email: z.string().trim().toLowerCase().email('A valid email is required').max(200),
});

const profileUpdateSchema = z.object({
  name: z.string().trim().min(2, 'Name is too short').max(80, 'Name is too long').optional(),
  image: optionalUrl,
  phone: z.string().trim().max(30).refine((value) => value === '' || /^[0-9+\-\s()]{6,30}$/.test(value), 'Phone number is invalid').optional(),
  address: z.string().trim().max(300, 'Address is too long').optional(),
});

const managerProfileUpdateSchema = z.object({
  businessName: z.string().trim().min(2, 'Business name is too short').max(120, 'Business name is too long').optional(),
  description: z.string().trim().max(1500, 'Description is too long').optional(),
  contactNumber: z.string().trim().min(6, 'Contact number is too short').max(30, 'Contact number is too long').optional(),
  address: z.string().trim().min(5, 'Address is too short').max(300, 'Address is too long').optional(),
  businessImage: optionalUrl,
  // Optional personal fields so the manager profile page can save everything in one call.
  name: z.string().trim().min(2, 'Name is too short').max(80, 'Name is too long').optional(),
  image: optionalUrl,
  phone: z.string().trim().max(30).refine((value) => value === '' || /^[0-9+\-\s()]{6,30}$/.test(value), 'Phone number is invalid').optional(),
});

const categoryCreateSchema = z.object({
  name: z.string().trim().min(2, 'Category name is too short').max(60, 'Category name is too long'),
  description: z.string().trim().min(5, 'Description must be at least 5 characters').max(500, 'Description is too long'),
  image: optionalUrl,
  icon: z.string().trim().max(50, 'Icon is too long').optional().default(''),
  isActive: z.boolean().optional().default(true),
  order: z.coerce.number().int().min(0).max(999).optional().default(0),
});

const categoryUpdateSchema = z.object({
  name: z.string().trim().min(2).max(60).optional(),
  description: z.string().trim().min(5).max(500).optional(),
  image: optionalUrl,
  icon: z.string().trim().max(50).optional(),
  isActive: z.boolean().optional(),
  order: z.coerce.number().int().min(0).max(999).optional(),
});

const adminCreateManagerSchema = z.object({
  name: z.string().trim().min(2, 'Name is too short').max(80, 'Name is too long'),
  email: z.string().trim().toLowerCase().email('A valid email is required').max(200),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128, 'Password is too long'),
  businessName: z.string().trim().min(2, 'Business name is too short').max(120, 'Business name is too long'),
  description: z.string().trim().max(1500).optional().default(''),
  contactNumber: z.string().trim().regex(/^[0-9+\-\s()]{6,30}$/, 'Contact number is invalid'),
  address: z.string().trim().max(300).optional().default(''),
  businessImage: optionalUrl,
}).superRefine((data, ctx) => {
  if (!isStrongPassword(data.password)) {
    ctx.addIssue({ code: 'custom', path: ['password'], message: PASSWORD_POLICY_MESSAGE });
  }
});

const roleChangeSchema = z.object({ role: z.enum(ALL_ROLES, { message: 'Role must be customer, manager, or admin' }) });

const managerStatusSchema = z.object({ status: z.enum(['active', 'inactive']) });

const managerAdminUpdateSchema = z.object({
  businessName: z.string().trim().min(2).max(120).optional(),
  description: z.string().trim().max(1500).optional(),
  contactNumber: z.string().trim().regex(/^[0-9+\-\s()]{6,30}$/, 'Contact number is invalid').optional(),
  address: z.string().trim().max(300).optional(),
  businessImage: optionalUrl,
});

const reviewDecisionSchema = z.object({
  status: z.enum(['Approved', 'Rejected']),
  adminNote: z.string().trim().max(500).optional().default(''),
});

const reportUpdateSchema = z.object({
  status: z.enum(['Resolved', 'Dismissed']),
  adminNote: z.string().trim().min(2, 'Admin note is required').max(1000),
});

const refundSchema = z.object({
  reason: z.string().trim().min(3, 'Refund reason is required').max(500),
  gatewayReference: z.string().trim().max(120).optional().default(''),
});

const bookingFlagSchema = z
  .object({
    flagged: z.boolean(),
    reason: z.string().trim().max(300).optional().default(''),
    note: z.string().trim().max(500).optional().default(''),
  })
  .superRefine((data, ctx) => {
    if (data.flagged && data.reason.length < 3) {
      ctx.addIssue({ code: 'custom', path: ['reason'], message: 'A reason (at least 3 characters) is required to flag a booking.' });
    }
  });

const paymentVerifySchema = z
  .object({
    bookingId: objectIdString.optional(),
    transactionId: z.string().trim().min(3).max(100).optional(),
  })
  .refine((data) => Boolean(data.bookingId || data.transactionId), {
    message: 'bookingId or transactionId is required.',
  });

// Public package list (Challenge 1: DB-level search + filter + sort + pagination).
const publicPackageQuerySchema = z.object({
  search: optionalQueryString(100),
  category: optionalQueryString(100),
  minPrice: optionalQueryNumber(z.coerce.number().finite().min(0, 'Minimum price cannot be negative').max(1000000)),
  maxPrice: optionalQueryNumber(z.coerce.number().finite().min(0, 'Maximum price cannot be negative').max(1000000)),
  guests: optionalQueryNumber(z.coerce.number().int().min(1).max(100000)),
  sort: z.preprocess(emptyToUndefined, z.enum(PACKAGE_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(12, 50),
});

const adminPackageQuerySchema = z.object({
  search: optionalQueryString(100),
  category: optionalQueryString(100),
  managerId: optionalQueryString(80),
  isPublished: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
  includeDeleted: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
  sort: z.preprocess(emptyToUndefined, z.enum(PACKAGE_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const managerPackageQuerySchema = z.object({
  search: optionalQueryString(100),
  category: optionalQueryString(80),
  isPublished: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
  sort: z.preprocess(emptyToUndefined, z.enum(PACKAGE_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const eventsQuerySchema = z.object({
  phase: z.preprocess(emptyToUndefined, z.enum(['upcoming', 'ongoing', 'completed', 'all']).default('all')),
  search: optionalQueryString(100),
  sort: z.preprocess(emptyToUndefined, z.enum(['event_date_asc', 'event_date_desc', 'newest']).optional()),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const calendarQuerySchema = z.object({
  from: optionalDateQuery,
  to: optionalDateQuery,
});

const paymentListQuerySchema = z.object({
  status: z.preprocess(emptyToUndefined, z.enum([...TRANSACTION_STATUSES, 'all']).optional()),
  search: optionalQueryString(100),
  sort: z.preprocess(emptyToUndefined, z.enum(TRANSACTION_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const adminTransactionQuerySchema = paymentListQuerySchema.extend({
  managerId: optionalQueryString(80),
  customerId: optionalQueryString(80),
  from: optionalDateQuery,
  to: optionalDateQuery,
});

const adminBookingQuerySchema = z.object({
  search: optionalQueryString(100),
  status: z.preprocess(emptyToUndefined, z.enum([...BOOKING_STATUSES, 'all']).optional()),
  paymentStatus: z.preprocess(emptyToUndefined, z.enum([...PAYMENT_STATUSES, 'all']).optional()),
  managerId: optionalQueryString(80),
  flagged: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
  eventDateFrom: optionalDateQuery,
  eventDateTo: optionalDateQuery,
  sort: z.preprocess(emptyToUndefined, z.enum(BOOKING_SORTS).default('newest')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const adminCustomerQuerySchema = z.object({
  search: optionalQueryString(100),
  role: z.preprocess(emptyToUndefined, z.enum([...ALL_ROLES, 'all']).optional()),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const adminManagerQuerySchema = z.object({
  search: optionalQueryString(100),
  status: z.preprocess(emptyToUndefined, z.enum(['active', 'inactive', 'all']).default('all')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const adminCategoryQuerySchema = z.object({
  search: optionalQueryString(100),
  page: pageSchema,
  limit: limitSchema(50, 100),
});

const paginationQuerySchema = z.object({
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const idParamSchema = z.object({ id: objectIdString });
const paginationOnly = (req) => {
  const q = parse(paginationQuerySchema, req.query);
  return { page: q.page, limit: q.limit, skip: (q.page - 1) * q.limit };
};

function sortToMongo(sort) {
  switch (sort) {
    case 'price_asc':
      return { pricePerPerson: 1, createdAt: -1 };
    case 'price_desc':
      return { pricePerPerson: -1, createdAt: -1 };
    case 'name_asc':
      return { name: 1 };
    case 'oldest':
      return { createdAt: 1 };
    case 'event_date_asc':
      return { eventDate: 1, createdAt: 1 };
    case 'event_date_desc':
      return { eventDate: -1, createdAt: -1 };
    case 'amount_desc':
      return { totalAmount: -1, createdAt: -1 };
    case 'amount_asc':
      return { amount: 1, createdAt: -1 };
    default:
      return { createdAt: -1 };
  }
}

/* ============================================================================
 * 5. BETTER AUTH (MongoDB adapter + email/password + Google + JWT plugin)
 * ========================================================================== */

if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
  console.warn('[seed] ADMIN_EMAIL / ADMIN_PASSWORD not set. No admin will be seeded automatically.');
}

const auth = betterAuth({
  baseURL: APP_URL,
  basePath: '/api/auth',
  secret: BETTER_AUTH_SECRET,
  database: mongodbAdapter(db),
  trustedOrigins: [...new Set([...CLIENT_ORIGINS, APP_URL, SERVER_URL])],
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 8,
    maxPasswordLength: 128,
  },
  socialProviders: GOOGLE_ENABLED
    ? {
        google: {
          clientId: GOOGLE_CLIENT_ID,
          clientSecret: GOOGLE_CLIENT_SECRET,
        },
      }
    : {},
  user: {
    additionalFields: {
      // input:false is the critical guard that stops clients from self-assigning roles.
      role: { type: 'string', defaultValue: ROLES.CUSTOMER, input: false },
      phone: { type: 'string', required: false, defaultValue: '', input: true },
      address: { type: 'string', required: false, defaultValue: '', input: true },
    },
  },
  session: {
    expiresIn: 60 * 60 * 24 * 7,
    updateAge: 60 * 60 * 24,
  },
  advanced: {
    useSecureCookies: APP_IS_HTTPS,
    defaultCookieAttributes: APP_IS_HTTPS
      ? { httpOnly: true, secure: true, sameSite: 'none', path: '/' }
      : { httpOnly: true, secure: false, sameSite: 'lax', path: '/' },
    // Behind Render/Railway/Nginx the client IP only exists in forwarded headers.
    // Without this, BetterAuth's built-in rate limiter cannot resolve an IP and
    // falls back to ONE shared bucket for every visitor (3 sign-ins / 10s for the
    // whole platform), which would randomly 429 real logins in production.
    ipAddress: {
      ipAddressHeaders: ['x-forwarded-for', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip'],
      trustedProxies: [
        '127.0.0.1',
        '::1',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
        'fc00::/7',
        'fe80::/10',
      ],
    },
    // BetterAuth's MongoDB adapter stores ids as ObjectId by default. Providing a
    // string id generator makes every BetterAuth id (user._id, session.userId,
    // account.userId ...) a plain 32-char hex string, so the rest of this API can
    // safely match them with the string userId values on our own collections.
    database: {
      generateId: () => crypto.randomBytes(16).toString('hex'),
    },
  },
  databaseHooks: {
    user: {
      create: {
        // Defence in depth: every signup starts as customer, regardless of payload.
        before: async (user) => ({ data: { ...user, role: ROLES.CUSTOMER } }),
      },
    },
  },
  hooks: {
    before: createAuthMiddleware(async (ctx) => {
      // Enforce the same strength policy on every path that sets a password, so a
      // weak reset/change password cannot bypass the sign-up policy.
      if (['/sign-up/email', '/reset-password', '/change-password', '/set-password'].includes(ctx.path)) {
        // sign-up uses `password`; reset/change/set use `newPassword`.
        const password = ctx.body?.password ?? ctx.body?.newPassword;
        if (typeof password !== 'string' || !isStrongPassword(password)) {
          throw new BetterAuthAPIError('BAD_REQUEST', { message: PASSWORD_POLICY_MESSAGE });
        }
      }
    }),
  },
  plugins: [
    jwt({
      jwt: {
        issuer: APP_URL,
        audience: APP_URL,
        expirationTime: JWT_EXPIRATION,
        definePayload: ({ user }) => ({
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
        }),
      },
    }),
  ],
});

/* ============================================================================
 * 6. AUTH MIDDLEWARE (Bearer JWT verified with BetterAuth JWKS; role from DB)
 * ========================================================================== */

// The Next.js client hosts the BetterAuth endpoints used by the browser
// (`<CLIENT_URL>/api/auth/*`) and signs the JWTs with that origin as issuer and
// audience. Verify against the client's JWKS so the two apps stay aligned even
// when this API is deployed on a different origin.
const AUTH_ISSUER_URL = PRIMARY_CLIENT_URL;
const JWKS = createRemoteJWKSet(new URL(`${AUTH_ISSUER_URL}/api/auth/jwks`));

async function verifyJwt(token) {
  try {
    const { payload } = await jwtVerify(token, JWKS, {
      issuer: AUTH_ISSUER_URL,
      audience: AUTH_ISSUER_URL,
    });
    return payload;
  } catch (error) {
    const code = String(error?.code || '');
    if (code === 'ERR_JWT_EXPIRED') {
      throw new ApiError(401, 'Your access token has expired. Please refresh your token and try again.');
    }
    if (code.startsWith('ERR_JWKS')) {
      console.error('[auth] Unable to fetch BetterAuth JWKS:', error.message);
      throw new ApiError(503, 'Authentication service is temporarily unavailable.');
    }
    throw new ApiError(401, 'Invalid authentication token.');
  }
}

async function resolveUserFromRequest(req) {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.trim()) {
    throw new ApiError(401, 'Authentication required. Send your Bearer token in the Authorization header.');
  }
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (!match) throw new ApiError(401, 'Authentication required. Use the format: Authorization: Bearer <token>');

  const payload = await verifyJwt(match[1]);
  const userId = typeof payload.sub === 'string' ? payload.sub : '';
  if (!userId) throw new ApiError(401, 'Invalid authentication token.');

  const user = await users.findOne({ _id: userId });
  if (!user) throw new ApiError(401, 'This account no longer exists.');

  const role = ALL_ROLES.includes(user.role) ? user.role : ROLES.CUSTOMER;
  return { ...serializeUser(user), role };
}

const requireAuth = async (req, res, next) => {
  req.user = await resolveUserFromRequest(req);

  if (req.user.role === ROLES.MANAGER) {
    const profile = await managers.findOne({ userId: req.user.id });
    if (!profile || profile.status !== 'active') {
      throw new ApiError(403, 'Your catering manager account is inactive. Please contact the platform admin.');
    }
    req.managerProfile = profile;
  }
  next();
};

const requireRole = (...allowedRoles) => (req, res, next) => {
  if (!req.user) throw new ApiError(401, 'Authentication required.');
  if (!allowedRoles.includes(req.user.role)) {
    throw new ApiError(403, 'You do not have permission to perform this action.');
  }
  next();
};

/* ============================================================================
 * 7. SERIALIZERS & DECORATORS
 * ========================================================================== */

function serializeUser(user) {
  if (!user) return null;
  return {
    id: safeId(user._id) || user.id,
    name: user.name || '',
    email: user.email || '',
    role: ALL_ROLES.includes(user.role) ? user.role : ROLES.CUSTOMER,
    image: user.image || '',
    phone: user.phone || '',
    address: user.address || '',
    emailVerified: Boolean(user.emailVerified),
    createdAt: user.createdAt || null,
    updatedAt: user.updatedAt || null,
  };
}

function serializeManagerProfile(profile) {
  if (!profile) return null;
  return {
    id: safeId(profile._id),
    userId: profile.userId,
    businessName: profile.businessName || '',
    description: profile.description || '',
    contactNumber: profile.contactNumber || '',
    address: profile.address || '',
    businessImage: profile.businessImage || '',
    status: profile.status || 'active',
    createdAt: profile.createdAt || null,
    updatedAt: profile.updatedAt || null,
  };
}

function serializeCategory(category, packageCount = undefined) {
  if (!category) return null;
  const data = {
    id: safeId(category._id),
    name: category.name,
    slug: category.slug,
    description: category.description || '',
    image: category.image || '',
    icon: category.icon || '',
    isActive: category.isActive !== false,
    order: Number(category.order) || 0,
    createdAt: category.createdAt || null,
    updatedAt: category.updatedAt || null,
  };
  if (packageCount !== undefined) data.packageCount = packageCount;
  return data;
}

function serializeMenuItem(item) {
  return {
    id: safeId(item._id),
    name: item.name,
    description: item.description || '',
    category: item.category || 'Others',
    image: item.image || '',
  };
}

function serializePackage(doc, { category = null, manager = null, rating = null, managerMode = 'none' } = {}) {
  const data = {
    id: safeId(doc._id),
    managerId: doc.managerId,
    name: doc.name,
    description: doc.description,
    categoryId: safeId(doc.categoryId),
    category: category
      ? { id: safeId(category._id), name: category.name, slug: category.slug }
      : null,
    image: doc.image || '',
    images: Array.isArray(doc.images) && doc.images.length ? doc.images : doc.image ? [doc.image] : [],
    pricePerPerson: Number(doc.pricePerPerson) || 0,
    minGuests: Number(doc.minGuests) || 1,
    menuItems: Array.isArray(doc.menuItems) ? doc.menuItems.map(serializeMenuItem) : [],
    menuItemCount: Array.isArray(doc.menuItems) ? doc.menuItems.length : 0,
    additionalInfo: doc.additionalInfo || '',
    isPublished: doc.isPublished !== false,
    isFeatured: Boolean(doc.isFeatured),
    isDeleted: Boolean(doc.isDeleted),
    deletedAt: doc.deletedAt || null,
    averageRating: roundRating(rating?.averageRating || 0),
    reviewCount: Number(rating?.reviewCount) || 0,
    createdAt: doc.createdAt || null,
    updatedAt: doc.updatedAt || null,
  };

  if (manager && managerMode !== 'none') {
    data.manager = {
      id: manager.userId,
      businessName: manager.businessName || '',
      businessImage: manager.businessImage || '',
    };
    if (managerMode === 'full' || managerMode === 'admin') {
      data.manager.description = manager.description || '';
      data.manager.contactNumber = manager.contactNumber || '';
      // The manager's address often IS their home address (it is seeded from the
      // personal profile), so it is only exposed to admins — never publicly.
      if (managerMode === 'admin') data.manager.address = manager.address || '';
    }
    if (managerMode === 'admin') data.manager.status = manager.status || 'inactive';
  }
  return data;
}

async function decoratePackageDocs(docs, { managerMode = 'none' } = {}) {
  if (!docs || !docs.length) return [];
  const categoryObjectIds = [
    ...new Set(docs.map((doc) => safeId(doc.categoryId)).filter((id) => id && /^[a-f\d]{24}$/i.test(id))),
  ].map((id) => new ObjectId(id));
  const managerUserIds = [...new Set(docs.map((doc) => doc.managerId).filter(Boolean))];
  const packageIds = docs.map((doc) => doc._id);

  const [categoryDocs, managerDocs, ratingRows] = await Promise.all([
    categoryObjectIds.length ? categories.find({ _id: { $in: categoryObjectIds } }).toArray() : [],
    managerMode !== 'none' && managerUserIds.length ? managers.find({ userId: { $in: managerUserIds } }).toArray() : [],
    reviewsCol
      .aggregate([
        { $match: { packageId: { $in: packageIds } } },
        { $group: { _id: '$packageId', averageRating: { $avg: '$rating' }, reviewCount: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const categoryMap = new Map(categoryDocs.map((category) => [safeId(category._id), category]));
  const managerMap = new Map(managerDocs.map((manager) => [manager.userId, manager]));
  const ratingMap = new Map(ratingRows.map((row) => [safeId(row._id), row]));

  return docs.map((doc) =>
    serializePackage(doc, {
      category: categoryMap.get(safeId(doc.categoryId)) || null,
      manager: managerMap.get(doc.managerId) || null,
      rating: ratingMap.get(safeId(doc._id)) || null,
      managerMode,
    }),
  );
}

async function getOneDecoratedPackage(doc, { managerMode = 'none' } = {}) {
  const [decorated] = await decoratePackageDocs([doc], { managerMode });
  return decorated;
}

function serializeTransaction(txn) {
  if (!txn) return null;
  return {
    id: safeId(txn._id),
    transactionId: txn.transactionId,
    bookingId: safeId(txn.bookingId),
    bookingCode: txn.bookingCode || '',
    customerId: txn.customerId || '',
    customerName: txn.customerName || '',
    customerEmail: txn.customerEmail || '',
    managerId: txn.managerId || '',
    managerBusinessName: txn.managerBusinessName || '',
    amount: Number(txn.amount) || 0,
    currency: txn.currency || 'BDT',
    paymentMethod: txn.paymentMethod || 'SSLCommerz',
    status: txn.status,
    valId: txn.valId || '',
    bankTranId: txn.bankTranId || '',
    cardType: txn.cardType || '',
    cardNo: txn.cardNo || '',
    gatewayStatus: txn.gatewayStatus || '',
    failureReason: txn.failureReason || '',
    refundReason: txn.refundReason || '',
    refundReference: txn.refundReference || '',
    refundedBy: txn.refundedBy || '',
    paidAt: txn.paidAt || null,
    failedAt: txn.failedAt || null,
    refundedAt: txn.refundedAt || null,
    createdAt: txn.createdAt || null,
    updatedAt: txn.updatedAt || null,
  };
}

function nextStatusesFor(booking) {
  if (booking.status === 'Pending') return ['Confirmed', 'Rejected'];
  const next = NEXT_EVENT_STATUS[booking.status];
  return next ? [next] : [];
}

function serializeBooking(doc, extras = {}) {
  if (!doc) return null;
  return {
    id: safeId(doc._id),
    bookingCode: doc.bookingCode,
    customerId: doc.customerId,
    customerName: doc.customerName || '',
    customerEmail: doc.customerEmail || '',
    customerPhone: doc.customerPhone || '',
    managerId: doc.managerId,
    managerBusinessName: doc.managerBusinessName || '',
    packageId: safeId(doc.packageId) || doc.packageSnapshot?.packageId || null,
    packageSnapshot: doc.packageSnapshot || null,
    eventType: doc.eventType,
    eventDate: doc.eventDate,
    eventLocation: doc.eventLocation,
    guestCount: Number(doc.guestCount) || 0,
    specialInstructions: doc.specialInstructions || '',
    pricePerPerson: Number(doc.pricePerPerson) || 0,
    totalAmount: Number(doc.totalAmount) || 0,
    status: doc.status,
    paymentStatus: doc.paymentStatus || 'Unpaid',
    allowedNextStatuses: nextStatusesFor(doc),
    rejectionReason: doc.rejectionReason || '',
    rejectedAt: doc.rejectedAt || null,
    acceptedAt: doc.acceptedAt || null,
    cancelledBy: doc.cancelledBy || '',
    cancellationReason: doc.cancellationReason || '',
    cancelledAt: doc.cancelledAt || null,
    completedAt: doc.completedAt || null,
    paidAt: doc.paidAt || null,
    refundedAt: doc.refundedAt || null,
    flagged: Boolean(doc.flagged),
    flagReason: doc.flagReason || '',
    flaggedAt: doc.flaggedAt || null,
    flaggedBy: doc.flaggedBy || '',
    statusHistory: Array.isArray(doc.statusHistory) ? doc.statusHistory : [],
    createdAt: doc.createdAt || null,
    updatedAt: doc.updatedAt || null,
    ...extras,
  };
}

function makeBookingCode() {
  const datePart = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const randomPart = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `CAT-${datePart}-${randomPart}`;
}

function makeTransactionId() {
  // 64 bits of randomness: the id is referenced by public gateway callbacks, so
  // it must not be guessable from a timestamp alone.
  return `TXN-${Date.now()}-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
}

function maskCardNumber(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  if (text.length <= 4) return text;
  return `${'*'.repeat(Math.max(text.length - 4, 4))}${text.slice(-4)}`;
}

function parseDateRange(fromValue, toValue) {
  const range = {};
  if (fromValue) {
    const from = new Date(fromValue);
    if (Number.isNaN(from.getTime())) throw new ApiError(400, 'Invalid start date.');
    range.$gte = from;
  }
  if (toValue) {
    const to = new Date(toValue);
    if (Number.isNaN(to.getTime())) throw new ApiError(400, 'Invalid end date.');
    // Date-only values should include the whole end day.
    if (/^\d{4}-\d{2}-\d{2}$/.test(String(toValue).trim())) to.setUTCHours(23, 59, 59, 999);
    range.$lte = to;
  }
  if (range.$gte && range.$lte && range.$gte.getTime() > range.$lte.getTime()) {
    throw new ApiError(400, 'Start date cannot be after end date.');
  }
  return Object.keys(range).length ? range : null;
}

/* ============================================================================
 * 8. NOTIFICATIONS, EMAIL & OTHER SHARED SERVICES
 * ========================================================================== */

async function notify({ userId, type, title, message, link = '' }) {
  if (!userId) return;
  try {
    await notificationsCol.insertOne({
      userId,
      type,
      title,
      message,
      link,
      read: false,
      createdAt: new Date(),
    });
  } catch (error) {
    console.error('[notify] Could not save notification:', error.message);
  }
}

async function notifyAdmins({ type, title, message, link = '' }) {
  try {
    const admins = await users.find({ role: ROLES.ADMIN }).project({ _id: 1 }).toArray();
    await Promise.all(admins.map((admin) => notify({ userId: safeId(admin._id), type, title, message, link })));
  } catch (error) {
    console.error('[notify] Could not notify admins:', error.message);
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
}

function emailLayout(title, lines, ctaPath = '') {
  const body = lines.map((line) => `<p style="margin:0 0 12px;line-height:1.65;color:#334155">${escapeHtml(line)}</p>`).join('');
  const cta = ctaPath
    ? `<p style="margin:22px 0 8px"><a href="${escapeHtml(`${PRIMARY_CLIENT_URL}${ctaPath}`)}" style="background:#14532d;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:10px;font-weight:700;display:inline-block">Open CaterPro</a></p>`
    : '';
  return `<!doctype html><html><body style="margin:0;background:#f8fafc;padding:28px;font-family:Arial,Helvetica,sans-serif">
    <div style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;overflow:hidden">
      <div style="background:#14532d;color:#ffffff;padding:20px 26px;font-size:22px;font-weight:800;letter-spacing:.3px">CaterPro</div>
      <div style="padding:26px">
        <h1 style="margin:0 0 18px;font-size:20px;color:#0f172a">${escapeHtml(title)}</h1>
        ${body}${cta}
      </div>
      <div style="padding:16px 26px;background:#f8fafc;color:#64748b;font-size:12px">This is an automated email from CaterPro. Please do not reply directly.</div>
    </div>
  </body></html>`;
}

async function sendEmailSafe({ to, subject, text, html }) {
  if (!to || !SMTP_ENABLED) return false;
  try {
    const config = { host: SMTP_HOST, port: SMTP_PORT, secure: SMTP_SECURE };
    if (SMTP_USER) config.auth = { user: SMTP_USER, pass: SMTP_PASS };
    const transporter = nodemailer.createTransport(config);
    await transporter.sendMail({ from: MAIL_FROM, to, subject, text, html });
    return true;
  } catch (error) {
    console.error('[mail] Could not send email:', error.message);
    return false;
  }
}

function queueEmail(options) {
  if (!SMTP_ENABLED || !options?.to) return;
  sendEmailSafe(options).catch(asyncNoop);
}

async function ensureManagerProfile(user, overrides = {}) {
  const now = new Date();
  const existing = await managers.findOne({ userId: user.id });
  const base = {
    businessName:
      overrides.businessName ||
      existing?.businessName ||
      `${(user.name || 'CaterPro Partner').trim()} Catering`,
    description: overrides.description ?? existing?.description ?? '',
    contactNumber: overrides.contactNumber ?? existing?.contactNumber ?? user.phone ?? '',
    address: overrides.address ?? existing?.address ?? user.address ?? '',
    businessImage: overrides.businessImage ?? existing?.businessImage ?? user.image ?? '',
    status: 'active',
    updatedAt: now,
  };

  if (existing) {
    await managers.updateOne({ _id: existing._id }, { $set: base });
    return managers.findOne({ _id: existing._id });
  }
  const doc = { userId: user.id, ...base, createdAt: now };
  const result = await managers.insertOne(doc);
  return { ...doc, _id: result.insertedId };
}

function buildVerificationMissingMessage() {
  return 'Payment gateway is not configured on the server. Please set SSLCOMMERZ_STORE_ID and SSLCOMMERZ_STORE_PASSWORD.';
}

/* ============================================================================
 * 9. EXPRESS APP, SECURITY MIDDLEWARE & BETTER AUTH HANDLER
 * ========================================================================== */

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', TRUST_PROXY_HOPS > 0 ? TRUST_PROXY_HOPS : false);

app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.setHeader('X-Request-Id', req.id);
  next();
});

app.use(
  helmet({
    contentSecurityPolicy: false, // JSON API; the frontend serves HTML.
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  }),
);

app.use(
  cors({
    origin(origin, callback) {
      // Requests without Origin (curl, server-to-server, payment gateway callbacks) are allowed.
      if (!origin) return callback(null, true);
      if (CLIENT_ORIGINS.has(normalizeOrigin(origin))) return callback(null, true);
      return callback(new ApiError(403, 'This origin is not allowed by CORS.'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    exposedHeaders: ['Content-Disposition', 'X-Request-Id'],
    maxAge: 86400,
  }),
);

app.use(
  '/uploads',
  express.static(UPLOADS_DIR, {
    index: false,
    fallthrough: true,
    etag: true,
    maxAge: '7d',
  }),
);

const limiterOptions = {
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skip: () => DISABLE_RATE_LIMIT,
};

const rateLimitHandler = (message) => (req, res) => {
  res.status(429).json({ success: false, message });
};

const globalApiLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 15 * 60 * 1000,
  limit: 1200,
  handler: rateLimitHandler('Too many requests. Please slow down and try again shortly.'),
});

const authLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 15 * 60 * 1000,
  limit: 60,
  handler: rateLimitHandler('Too many authentication attempts. Please try again in a few minutes.'),
});

const aiLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 5 * 60 * 1000,
  limit: 25,
  handler: rateLimitHandler('Too many AI assistant requests. Please wait a few minutes and try again.'),
});

const paymentLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 15 * 60 * 1000,
  limit: 30,
  handler: rateLimitHandler('Too many payment attempts. Please try again later.'),
});

// Public gateway callbacks/IPN: they must stay reachable for SSLCommerz, but are
// rate limited so nobody can hammer the validator API through this server.
const gatewayCallbackLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 15 * 60 * 1000,
  limit: 120,
  handler: rateLimitHandler('Too many payment callbacks. Please try again later.'),
});

const formLimiter = rateLimit({
  ...limiterOptions,
  windowMs: 15 * 60 * 1000,
  limit: 120,
  handler: rateLimitHandler('Too many requests. Please slow down and try again shortly.'),
});

app.use('/api', globalApiLimiter);
app.use(['/api/auth/sign-in/email', '/api/auth/sign-up/email'], authLimiter);

// BetterAuth must be mounted BEFORE express.json / urlencoded body parsers.
app.all(['/api/auth', '/api/auth/*splat'], toNodeHandler(auth));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

/* ============================================================================
 * 10. HEALTH & PUBLIC CATALOGUE APIs
 * ========================================================================== */

async function getActiveManagerIds() {
  const rows = await managers.find({ status: 'active' }).project({ userId: 1 }).toArray();
  return rows.map((row) => row.userId).filter(Boolean);
}

async function publicPackageFilter(extra = {}) {
  const activeIds = await getActiveManagerIds();
  return {
    ...extra,
    isPublished: true,
    isDeleted: { $ne: true },
    managerId: { $in: activeIds },
  };
}

async function findPublicPackageOrThrow(packageObjectId) {
  const activeIds = await getActiveManagerIds();
  if (!activeIds.length) throw new ApiError(404, 'Catering package not found.');
  const doc = await packagesCol.findOne({
    _id: packageObjectId,
    isPublished: true,
    isDeleted: { $ne: true },
    managerId: { $in: activeIds },
  });
  if (!doc) throw new ApiError(404, 'Catering package not found.');
  return doc;
}

async function resolveCategoryFilter(value) {
  if (/^[a-f\d]{24}$/i.test(value)) return new ObjectId(value);
  const category = await categories.findOne({ slug: String(value).trim().toLowerCase() });
  return category ? category._id : null;
}

function serializeReview(review) {
  return {
    id: safeId(review._id),
    bookingId: safeId(review.bookingId),
    packageId: safeId(review.packageId),
    managerId: review.managerId || '',
    rating: Number(review.rating) || 0,
    comment: review.comment || '',
    customerName: review.customerName || 'CaterPro Customer',
    customerImage: review.customerImage || '',
    packageName: review.packageName || '',
    createdAt: review.createdAt || null,
  };
}

function serializeApplication(doc, extras = {}) {
  return {
    id: safeId(doc._id),
    applicantId: doc.applicantId,
    applicantName: doc.applicantName || extras.applicantName || '',
    applicantEmail: doc.applicantEmail || extras.applicantEmail || '',
    businessName: doc.businessName,
    description: doc.description || '',
    contactNumber: doc.contactNumber || '',
    address: doc.address || '',
    businessImage: doc.businessImage || '',
    status: doc.status,
    adminNote: doc.adminNote || '',
    reviewedBy: doc.reviewedBy || '',
    reviewedAt: doc.reviewedAt || null,
    createdAt: doc.createdAt || null,
    updatedAt: doc.updatedAt || null,
  };
}

app.get('/', (req, res) => {
  ok(res, {
    name: 'CaterPro API',
    description: 'Catering Service Management Platform — REST API',
    version: '1.0.0',
    status: 'running',
    health: '/api/health',
    authBase: '/api/auth',
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/health', async (req, res) => {
  try {
    await db.command({ ping: 1 });
  } catch (error) {
    console.error('[health] MongoDB ping failed:', error.message);
    throw new ApiError(503, 'Database is unavailable.');
  }
  ok(res, {
    status: 'ok',
    database: 'connected',
    environment: NODE_ENV,
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/categories', async (req, res) => {
  const activeIds = await getActiveManagerIds();
  const [categoryDocs, countRows] = await Promise.all([
    categories.find({ isActive: true }).sort({ order: 1, name: 1 }).toArray(),
    activeIds.length
      ? packagesCol
          .aggregate([
            {
              $match: {
                isDeleted: { $ne: true },
                isPublished: true,
                managerId: { $in: activeIds },
              },
            },
            { $group: { _id: '$categoryId', packageCount: { $sum: 1 } } },
          ])
          .toArray()
      : [],
  ]);
  const countMap = new Map(countRows.map((row) => [safeId(row._id), row.packageCount]));
  ok(
    res,
    categoryDocs.map((category) => serializeCategory(category, countMap.get(safeId(category._id)) || 0)),
  );
});

// Public package listing: search, category, price range, guest count, sorting and pagination
// are all executed by MongoDB (not by filtering an already-downloaded array on the client).
app.get('/api/packages', async (req, res) => {
  const q = parse(publicPackageQuerySchema, req.query);

  if (q.minPrice !== undefined && q.maxPrice !== undefined && q.minPrice > q.maxPrice) {
    throw new ApiError(400, 'Minimum price cannot be greater than maximum price.');
  }

  const filter = await publicPackageFilter();
  if (q.search) filter.name = { $regex: escapeRegex(q.search), $options: 'i' };

  if (q.category) {
    const categoryFilter = await resolveCategoryFilter(q.category);
    if (!categoryFilter) {
      return ok(res, [], 200, paginationMeta(0, q.page, q.limit));
    }
    filter.categoryId = categoryFilter;
  }

  if (q.minPrice !== undefined || q.maxPrice !== undefined) {
    filter.pricePerPerson = {};
    if (q.minPrice !== undefined) filter.pricePerPerson.$gte = q.minPrice;
    if (q.maxPrice !== undefined) filter.pricePerPerson.$lte = q.maxPrice;
  }
  if (q.guests !== undefined) filter.minGuests = { $lte: q.guests };

  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    packagesCol.find(filter).sort(sortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    packagesCol.countDocuments(filter),
  ]);
  const data = await decoratePackageDocs(docs, { managerMode: 'summary' });
  return ok(res, data, 200, paginationMeta(total, q.page, q.limit));
});

app.get('/api/packages/featured', async (req, res) => {
  const q = parse(z.object({ limit: limitSchema(6, 12) }), req.query);
  const baseFilter = await publicPackageFilter();

  const [featuredDocs, latestDocs] = await Promise.all([
    packagesCol.find({ ...baseFilter, isFeatured: true }).sort({ createdAt: -1 }).limit(q.limit).toArray(),
    packagesCol.find(baseFilter).sort({ createdAt: -1 }).limit(q.limit).toArray(),
  ]);

  const seen = new Set();
  const docs = [];
  for (const doc of [...featuredDocs, ...latestDocs]) {
    const id = safeId(doc._id);
    if (seen.has(id)) continue;
    seen.add(id);
    docs.push(doc);
    if (docs.length >= q.limit) break;
  }

  const data = await decoratePackageDocs(docs, { managerMode: 'summary' });
  return ok(res, data, 200, { total: data.length });
});

app.get('/api/packages/:id', async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const doc = await findPublicPackageOrThrow(new ObjectId(id));
  const data = await getOneDecoratedPackage(doc, { managerMode: 'full' });
  const latestReviews = await reviewsCol.find({ packageId: doc._id }).sort({ createdAt: -1 }).limit(3).toArray();
  data.reviews = latestReviews.map(serializeReview);
  return ok(res, data);
});

app.get('/api/packages/:id/reviews', async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const pkg = await findPublicPackageOrThrow(new ObjectId(id));
  const { page, limit, skip } = paginationOnly(req);
  const filter = { packageId: pkg._id };
  const [docs, total] = await Promise.all([
    reviewsCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    reviewsCol.countDocuments(filter),
  ]);
  return ok(res, docs.map(serializeReview), 200, paginationMeta(total, page, limit));
});

app.get('/api/testimonials', async (req, res) => {
  const q = parse(z.object({ limit: limitSchema(6, 12) }), req.query);
  const docs = await reviewsCol
    .find({ comment: { $ne: '' } })
    .sort({ createdAt: -1 })
    .limit(q.limit)
    .toArray();
  return ok(res, docs.map(serializeReview), 200, { total: docs.length });
});

/* ============================================================================
 * 11. CATERPRO AI ASSISTANT (Gemini, grounded in live package data)
 * ========================================================================== */

const aiChatSchema = z.object({
  message: z.string().trim().min(2, 'Please write a slightly longer message').max(1500, 'Message is too long'),
  history: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().trim().min(1).max(2000),
      }),
    )
    .max(12, 'Conversation history is too long')
    .optional()
    .default([]),
  eventType: z.preprocess(emptyToUndefined, z.string().trim().max(60).optional()),
  guestCount: optionalQueryNumber(z.coerce.number().int().min(1).max(100000)),
  budget: optionalQueryNumber(z.coerce.number().finite().min(0).max(1000000000)),
  preferences: z.preprocess(emptyToUndefined, z.string().trim().max(500).optional()),
});

app.post('/api/ai/chat', aiLimiter, async (req, res) => {
  const body = parse(aiChatSchema, req.body);

  // Always pull the package catalogue from MongoDB on every request so recommendations
  // can never contain invented packages, stale prices, or unavailable services.
  const filter = await publicPackageFilter();
  const packageDocs = await packagesCol.find(filter).sort({ isFeatured: -1, createdAt: -1 }).limit(60).toArray();
  const packages = await decoratePackageDocs(packageDocs, { managerMode: 'summary' });

  if (!packages.length) {
    return ok(res, {
      reply:
        'There are no catering packages published on CaterPro right now. Please check back soon or contact our team through the Contact page.',
      recommendations: [],
      source: 'catalog',
    });
  }

  if (!GEMINI_API_KEY) {
    throw new ApiError(
      503,
      'The CaterPro AI Assistant is not configured yet. Please set GEMINI_API_KEY on the server.',
    );
  }

  const packageById = new Map(packages.map((pkg) => [pkg.id, pkg]));
  const catalogue = packages.map((pkg) => ({
    id: pkg.id,
    name: pkg.name,
    category: pkg.category?.name || 'Uncategorized',
    pricePerPersonBDT: pkg.pricePerPerson,
    minGuests: pkg.minGuests,
    estimatedTotalForGuestCount:
      body.guestCount !== undefined ? roundMoney(pkg.pricePerPerson * body.guestCount) : null,
    description: String(pkg.description || '').slice(0, 300),
    includedMenuItems: pkg.menuItems.map((item) => `${item.name} (${item.category})`),
    additionalInfo: String(pkg.additionalInfo || '').slice(0, 200),
    managerBusinessName: pkg.manager?.businessName || 'CaterPro Partner',
    averageRating: pkg.averageRating,
    reviewCount: pkg.reviewCount,
  }));

  const contextLines = [];
  if (body.eventType) contextLines.push(`Event type: ${body.eventType}`);
  if (body.guestCount !== undefined) contextLines.push(`Estimated guests: ${body.guestCount}`);
  if (body.budget !== undefined) contextLines.push(`Total budget: BDT ${body.budget}`);
  if (body.preferences) contextLines.push(`Food preferences / requirements: ${body.preferences}`);
  const contextBlock = contextLines.length ? contextLines.join('\n') : 'No structured context provided.';

  const systemInstruction = `You are "CaterPro Assistant", the helpful AI catering concierge for CaterPro, a catering service management platform in Bangladesh (currency: BDT).

STRICT GROUNDING RULES:
1. The PACKAGES JSON below is the ONLY source of catering packages, prices, minimum guest counts, menu items and availability. Never invent, guess, or modify a package, price, menu item, manager name or availability.
2. Only recommend packages whose "id" appears in the PACKAGES JSON. Suggest at most 3 package ids in recommendedPackageIds.
3. Estimated total = pricePerPersonBDT x guestCount. A package fits the guest count only when guestCount >= minGuests. If a budget is given, prefer packages whose estimated total is <= budget.
4. If nothing fits every requirement, say so honestly, then suggest the closest alternatives from the JSON and explain the trade-off (budget or minimum guests). Do not invent discounts.
5. Never quote a price other than the package price in the JSON, and never claim a package is available if it is not listed.

CATERPRO BOOKING & PAYMENT PROCESS (use this to answer FAQs):
- Customer explores packages and submits a booking request with event type, date, location, guest count and special instructions.
- The catering manager reviews and accepts or rejects the request. No payment is needed to request or confirm a booking.
- Once accepted, the booking becomes Confirmed. The manager then moves the event through Preparation -> In Progress -> Completed.
- CaterPro is strictly "Pay After Service Completion": the customer pays the FULL booking amount online only after the manager marks the event Completed.
- Total booking amount is fixed by the backend: price per person x guest count. There is no quotation, negotiation, advance payment or partial payment.
- After successful payment verification the booking payment status becomes Paid, and the customer can leave a review.

STYLE:
- Be warm, concise and practical (usually 80-170 words).
- Mention prices in BDT and show the estimated total for the customer's guest count when relevant.
- If the customer asks something outside catering/CaterPro, politely steer back.
- Reply ONLY with JSON matching the schema: {"reply": string, "recommendedPackageIds": string[]}.

PACKAGES JSON:
${JSON.stringify(catalogue)}`;

  const historyContents = body.history.map((item) => ({
    role: item.role === 'assistant' ? 'model' : 'user',
    parts: [{ text: item.content }],
  }));

  const requestBody = {
    system_instruction: { parts: [{ text: systemInstruction }] },
    contents: [
      ...historyContents,
      {
        role: 'user',
        parts: [
          {
            text: `Customer details:\n${contextBlock}\n\nCustomer message:\n${body.message}`,
          },
        ],
      },
    ],
    generationConfig: {
      temperature: 0.35,
      maxOutputTokens: 900,
      responseMimeType: 'application/json',
      responseSchema: {
        type: 'OBJECT',
        properties: {
          reply: { type: 'STRING' },
          recommendedPackageIds: { type: 'ARRAY', items: { type: 'STRING' } },
        },
        required: ['reply', 'recommendedPackageIds'],
      },
    },
  };

  let geminiResponse;
  try {
    geminiResponse = await fetch(
      `${GEMINI_API_BASE_URL}/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': GEMINI_API_KEY,
        },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(30000),
      },
    );
  } catch (error) {
    console.error('[ai] Gemini request failed:', error.message);
    throw new ApiError(502, 'The AI assistant could not be reached right now. Please try again in a moment.');
  }

  if (!geminiResponse.ok) {
    const errorText = await geminiResponse.text().catch(() => '');
    console.error(`[ai] Gemini returned ${geminiResponse.status}: ${errorText.slice(0, 400)}`);
    if (geminiResponse.status === 429) {
      throw new ApiError(429, 'The AI assistant is busy right now. Please try again in a minute.');
    }
    throw new ApiError(502, 'The AI assistant could not generate a response right now. Please try again later.');
  }

  let geminiData;
  try {
    geminiData = await geminiResponse.json();
  } catch (error) {
    console.error('[ai] Could not parse Gemini response:', error.message);
    throw new ApiError(502, 'The AI assistant returned an unreadable response. Please try again.');
  }

  const rawText = (geminiData?.candidates?.[0]?.content?.parts || [])
    .map((part) => part?.text || '')
    .join('')
    .trim();

  if (!rawText) {
    const finishReason = geminiData?.candidates?.[0]?.finishReason || 'unknown';
    console.warn('[ai] Gemini returned an empty response. finishReason:', finishReason);
    throw new ApiError(502, 'The AI assistant did not return an answer. Please try rephrasing your question.');
  }

  let parsed = null;
  try {
    parsed = JSON.parse(rawText.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, ''));
  } catch {
    parsed = null;
  }

  const rawReply = typeof parsed?.reply === 'string' && parsed.reply.trim() ? parsed.reply.trim() : rawText;
  const rawIds = Array.isArray(parsed?.recommendedPackageIds) ? parsed.recommendedPackageIds : [];

  const recommendedIds = [];
  for (const candidate of rawIds) {
    const id = typeof candidate === 'string' ? candidate.trim() : '';
    if (packageById.has(id) && !recommendedIds.includes(id)) recommendedIds.push(id);
    if (recommendedIds.length >= 3) break;
  }

  const recommendations = recommendedIds.map((id) => {
    const pkg = packageById.get(id);
    const item = {
      id: pkg.id,
      name: pkg.name,
      description: pkg.description,
      image: pkg.image,
      category: pkg.category,
      pricePerPerson: pkg.pricePerPerson,
      minGuests: pkg.minGuests,
      averageRating: pkg.averageRating,
      reviewCount: pkg.reviewCount,
      manager: pkg.manager,
      menuItems: pkg.menuItems,
      additionalInfo: pkg.additionalInfo,
    };
    if (body.guestCount !== undefined) item.estimatedTotalForGuestCount = roundMoney(pkg.pricePerPerson * body.guestCount);
    return item;
  });

  // If the model returned ids but all were invalid, strip any accidental id-like claims from reply
  // by simply returning the sanitized reply + verified recommendations (frontend renders real cards).
  return ok(res, {
    reply: rawReply,
    recommendations,
    availablePackageCount: packages.length,
    source: 'gemini',
    model: GEMINI_MODEL,
  });
});

/* ============================================================================
 * 12. IMAGE UPLOADS (Cloudinary when configured, local /uploads fallback)
 * ========================================================================== */

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter(req, file, callback) {
    const allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
    if (!allowed.includes(file.mimetype)) {
      return callback(new ApiError(400, 'Only JPG, PNG, WEBP or GIF images are allowed.'));
    }
    return callback(null, true);
  },
});

const MIME_EXTENSION = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
  'image/gif': '.gif',
};

// The declared MIME type comes from the client and can be spoofed, so the file
// content itself is checked against real image signatures before anything is stored.
function detectImageType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'image/jpeg';
  if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) return 'image/png';
  if (buffer.toString('ascii', 0, 4) === 'GIF8') return 'image/gif';
  if (buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

// Best-effort per-account daily upload cap so one account cannot fill the disk
// with the local ./uploads fallback (Cloudinary deployments are unaffected).
const UPLOAD_DAILY_LIMIT = 50;
const uploadQuota = new Map();

function consumeUploadQuota(userId) {
  const today = new Date().toISOString().slice(0, 10);
  const entry = uploadQuota.get(userId);
  if (!entry || entry.date !== today) {
    if (uploadQuota.size > 5000) {
      for (const [key, value] of uploadQuota) if (value.date !== today) uploadQuota.delete(key);
    }
    uploadQuota.set(userId, { date: today, count: 1 });
    return true;
  }
  if (entry.count >= UPLOAD_DAILY_LIMIT) return false;
  entry.count += 1;
  return true;
}

function uploadBufferToCloudinary(buffer) {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: 'caterpro',
        resource_type: 'image',
        transformation: [{ width: 1600, height: 1600, crop: 'limit', quality: 'auto', fetch_format: 'auto' }],
      },
      (error, result) => {
        if (error) return reject(error);
        return resolve(result);
      },
    );
    stream.end(buffer);
  });
}

app.post('/api/uploads/image', formLimiter, requireAuth, upload.single('image'), async (req, res) => {
  if (!req.file) throw new ApiError(400, 'An image file is required. Use multipart/form-data with field name "image".');

  const detectedType = detectImageType(req.file.buffer);
  if (!detectedType) throw new ApiError(400, 'The uploaded file is not a valid JPG, PNG, WEBP or GIF image.');
  if (!consumeUploadQuota(req.user.id)) {
    throw new ApiError(429, `Daily upload limit of ${UPLOAD_DAILY_LIMIT} images reached. Please try again tomorrow.`);
  }

  if (CLOUDINARY_ENABLED) {
    let result;
    try {
      result = await uploadBufferToCloudinary(req.file.buffer);
    } catch (error) {
      console.error('[upload] Cloudinary upload failed:', error.message);
      throw new ApiError(502, 'Image upload failed. Please try again.');
    }
    return ok(res, { url: result.secure_url, publicId: result.public_id, provider: 'cloudinary' }, 201);
  }

  const extension = MIME_EXTENSION[detectedType] || '.jpg';
  const filename = `${Date.now()}-${crypto.randomUUID()}${extension}`;
  await fs.promises.writeFile(path.join(UPLOADS_DIR, filename), req.file.buffer);
  return ok(res, { url: `${SERVER_URL}/uploads/${filename}`, publicId: filename, provider: 'local' }, 201);
});

/* ============================================================================
 * 13. AUTHENTICATED PROFILE, NOTIFICATIONS & PARTNER APPLICATIONS
 * ========================================================================== */

app.get('/api/me', requireAuth, async (req, res) => {
  const unreadCount = await notificationsCol.countDocuments({ userId: req.user.id, read: false });
  return ok(res, {
    user: req.user,
    managerProfile: req.managerProfile ? serializeManagerProfile(req.managerProfile) : null,
    unreadNotifications: unreadCount,
    permissions: {
      canManagePlatform: req.user.role === ROLES.ADMIN,
      canManageCatering: req.user.role === ROLES.MANAGER,
      canBook: req.user.role === ROLES.CUSTOMER,
    },
  });
});

app.patch('/api/profile', formLimiter, requireAuth, async (req, res) => {
  const body = parse(profileUpdateSchema, req.body);
  const update = {};
  for (const key of ['name', 'image', 'phone', 'address']) {
    if (body[key] !== undefined) update[key] = body[key];
  }
  if (!Object.keys(update).length) throw new ApiError(400, 'No profile fields were provided to update.');

  const now = new Date();
  update.updatedAt = now;
  await users.updateOne({ _id: req.user.id }, { $set: update });

  // If a manager changes their personal name/image, keep empty business fields in sync.
  if (req.user.role === ROLES.MANAGER) {
    const managerUpdate = { updatedAt: now };
    if (body.name !== undefined) managerUpdate.nameSnapshot = body.name;
    if (Object.keys(managerUpdate).length > 1) {
      await managers.updateOne({ userId: req.user.id }, { $set: managerUpdate });
    }
  }

  const updated = await users.findOne({ _id: req.user.id });
  const data = { user: serializeUser(updated) };
  if (req.user.role === ROLES.MANAGER) {
    const profile = await managers.findOne({ userId: req.user.id });
    data.managerProfile = serializeManagerProfile(profile);
  }
  return ok(res, data);
});

app.get('/api/notifications', requireAuth, async (req, res) => {
  const q = parse(
    z.object({
      limit: limitSchema(30, 50),
      unreadOnly: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
    }),
    req.query,
  );
  const filter = { userId: req.user.id };
  if (q.unreadOnly === 'true') filter.read = false;
  const [docs, unreadCount] = await Promise.all([
    notificationsCol.find(filter).sort({ createdAt: -1 }).limit(q.limit).toArray(),
    notificationsCol.countDocuments({ userId: req.user.id, read: false }),
  ]);
  return ok(
    res,
    docs.map((doc) => ({
      id: safeId(doc._id),
      type: doc.type,
      title: doc.title,
      message: doc.message,
      link: doc.link || '',
      read: Boolean(doc.read),
      readAt: doc.readAt || null,
      createdAt: doc.createdAt || null,
    })),
    200,
    { unreadCount },
  );
});

app.patch('/api/notifications/read-all', requireAuth, async (req, res) => {
  const now = new Date();
  const result = await notificationsCol.updateMany(
    { userId: req.user.id, read: false },
    { $set: { read: true, readAt: now } },
  );
  return ok(res, { modifiedCount: result.modifiedCount });
});

app.patch('/api/notifications/:id/read', requireAuth, async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const notificationId = new ObjectId(id);
  const now = new Date();
  const updated = await notificationsCol.findOneAndUpdate(
    { _id: notificationId, userId: req.user.id },
    { $set: { read: true, readAt: now } },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Notification not found.');
  return ok(res, {
    id: safeId(updated._id),
    type: updated.type,
    title: updated.title,
    message: updated.message,
    link: updated.link || '',
    read: Boolean(updated.read),
    readAt: updated.readAt || null,
    createdAt: updated.createdAt || null,
  });
});

// A customer applies to become a catering partner. Only an admin can approve and
// promote the account, so nobody can self-assign the manager role.
app.post('/api/partner-applications', formLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const body = parse(partnerApplicationSchema, req.body);
  const pending = await applicationsCol.findOne({ applicantId: req.user.id, status: 'Pending' });
  if (pending) throw new ApiError(409, 'You already have a pending partner application. Please wait for admin review.');

  const now = new Date();
  const doc = {
    applicantId: req.user.id,
    applicantName: req.user.name,
    applicantEmail: req.user.email,
    businessName: body.businessName,
    description: body.description,
    contactNumber: body.contactNumber,
    address: body.address,
    businessImage: body.businessImage || '',
    status: 'Pending',
    adminNote: '',
    reviewedBy: '',
    reviewedAt: null,
    createdAt: now,
    updatedAt: now,
  };
  const result = await applicationsCol.insertOne(doc);
  await notifyAdmins({
    type: 'partner_application',
    title: 'New catering partner application',
    message: `${req.user.name} applied with "${body.businessName}". Review it in Manage Catering Managers.`,
    link: '/dashboard/admin/managers',
  });
  return ok(res, serializeApplication({ ...doc, _id: result.insertedId }), 201);
});

app.get('/api/partner-applications/me', requireAuth, async (req, res) => {
  const doc = await applicationsCol.findOne({ applicantId: req.user.id }, { sort: { createdAt: -1 } });
  return ok(res, doc ? serializeApplication(doc) : null);
});

/* ------------------------- Public: Contact & Newsletter ------------------ */

// Contact Us form. Public so visitors without an account can reach the team;
// the message is stored for the admin and an in-app notification is raised.
app.post('/api/contact', formLimiter, async (req, res) => {
  const body = parse(contactMessageSchema, req.body);

  const now = new Date();
  const doc = {
    name: body.name,
    email: body.email,
    subject: body.subject || 'Contact form enquiry',
    message: body.message,
    status: 'New',
    source: 'contact-form',
    userId: null,
    readAt: null,
    createdAt: now,
    updatedAt: now,
  };

  // Logged-in visitors get their message linked to their account (optional).
  try {
    const header = req.headers.authorization;
    if (typeof header === 'string' && /^Bearer\s+\S+$/i.test(header.trim())) {
      const user = await resolveUserFromRequest(req);
      doc.userId = user.id;
    }
  } catch {
    // Anonymous contact submissions are perfectly valid.
  }

  const result = await contactMessagesCol.insertOne(doc);

  await notifyAdmins({
    type: 'contact_message',
    title: 'New contact message',
    message: `${body.name} sent a message: ${String(doc.subject).slice(0, 80)}`,
    link: '/dashboard/admin/messages',
  });
  queueEmail({
    to: ADMIN_EMAIL || undefined,
    subject: `CaterPro contact: ${doc.subject}`,
    text: `From: ${body.name} <${body.email}>\n\n${body.message}`,
    html: emailLayout(
      'New contact message',
      [
        `<strong>${escapeHtml(body.name)}</strong> &lt;${escapeHtml(body.email)}&gt;`,
        `<strong>Subject:</strong> ${escapeHtml(doc.subject)}`,
        escapeHtml(body.message).replace(/\n/g, '<br/>'),
      ],
      '/dashboard/admin/messages',
    ),
  });

  return ok(
    res,
    {
      id: safeId(result.insertedId),
      name: doc.name,
      email: doc.email,
      subject: doc.subject,
      status: doc.status,
      createdAt: doc.createdAt,
    },
    201,
  );
});

// Newsletter subscription (footer). Idempotent: re-submitting is not an error.
app.post('/api/newsletter/subscribe', formLimiter, async (req, res) => {
  const body = parse(newsletterSubscribeSchema, req.body);

  const existing = await newsletterSubscribersCol.findOne({ email: body.email });
  if (existing) {
    if (existing.status !== 'subscribed') {
      await newsletterSubscribersCol.updateOne(
        { _id: existing._id },
        { $set: { status: 'subscribed', unsubscribedAt: null, updatedAt: new Date() } },
      );
    }
    return ok(res, { email: body.email, status: 'subscribed', alreadySubscribed: true });
  }

  const now = new Date();
  try {
    await newsletterSubscribersCol.insertOne({
      email: body.email,
      status: 'subscribed',
      source: 'footer',
      userId: null,
      subscribedAt: now,
      unsubscribedAt: null,
      createdAt: now,
      updatedAt: now,
    });
  } catch (error) {
    if (error?.code !== 11000) throw error;
    return ok(res, { email: body.email, status: 'subscribed', alreadySubscribed: true });
  }

  return ok(res, { email: body.email, status: 'subscribed', alreadySubscribed: false }, 201);
});

/* ============================================================================
 * 14. BOOKINGS — CREATE, REVIEWS, REPORTS & PDF QUOTATION
 * ========================================================================== */

function bookingFilterFromQuery(q, base = {}) {
  const filter = { ...base };
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: 'i' };
    filter.$or = [
      { customerName: rx },
      { customerEmail: rx },
      { bookingCode: rx },
      { eventType: rx },
      { managerBusinessName: rx },
    ];
  }
  if (q.status && q.status !== 'all') filter.status = q.status;
  if (q.paymentStatus && q.paymentStatus !== 'all') filter.paymentStatus = q.paymentStatus;
  return filter;
}

function transactionFilterFromQuery(q, base = {}) {
  const filter = { ...base };
  if (q.status && q.status !== 'all') filter.status = q.status;
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: 'i' };
    filter.$or = [
      { transactionId: rx },
      { bookingCode: rx },
      { customerName: rx },
      { customerEmail: rx },
      { managerBusinessName: rx },
    ];
  }
  return filter;
}

function bookingSortToMongo(sort) {
  switch (sort) {
    case 'oldest':
      return { createdAt: 1 };
    case 'event_date_asc':
      return { eventDate: 1, createdAt: 1 };
    case 'event_date_desc':
      return { eventDate: -1, createdAt: -1 };
    case 'amount_desc':
      return { totalAmount: -1, createdAt: -1 };
    default:
      return { createdAt: -1 };
  }
}

function transactionSortToMongo(sort) {
  switch (sort) {
    case 'oldest':
      return { createdAt: 1 };
    case 'amount_desc':
      return { amount: -1, createdAt: -1 };
    case 'amount_asc':
      return { amount: 1, createdAt: -1 };
    default:
      return { createdAt: -1 };
  }
}

function startOfMonthsAgo(count) {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - (count - 1), 1));
}

function fillMonthlySeries(keys, rows, buildItem) {
  const rowMap = new Map(rows.map((row) => [row._id, row]));
  return keys.map((key) => buildItem(key, rowMap.get(key) || {}));
}

async function summarizeTransactions(match) {
  const rows = await transactionsCol
    .aggregate([
      { $match: match },
      { $group: { _id: '$status', count: { $sum: 1 }, amount: { $sum: '$amount' } } },
    ])
    .toArray();
  const byStatus = Object.fromEntries(TRANSACTION_STATUSES.map((status) => [status, { count: 0, amount: 0 }]));
  for (const row of rows) {
    if (byStatus[row._id]) byStatus[row._id] = { count: row.count, amount: roundMoney(row.amount) };
  }
  return {
    byStatus,
    totalReceived: byStatus.Paid.amount,
    successfulTransactions: byStatus.Paid.count,
    pendingTransactions: byStatus.Pending.count,
    pendingAmount: byStatus.Pending.amount,
    failedTransactions: byStatus.Failed.count,
    cancelledTransactions: byStatus.Cancelled.count,
    refundedTransactions: byStatus.Refunded.count,
    refundedAmount: byStatus.Refunded.amount,
  };
}

app.post('/api/bookings', formLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  // Only these validated fields are read. pricePerPerson / totalAmount / status / paymentStatus
  // sent by a client are stripped by Zod and can never influence the calculation.
  const body = parse(bookingCreateSchema, req.body);

  const pkg = await findPublicPackageOrThrow(new ObjectId(body.packageId));
  const managerProfile = await managers.findOne({ userId: pkg.managerId, status: 'active' });
  if (!managerProfile) throw new ApiError(404, 'Catering package not found.');
  const categoryDoc = await categories.findOne({ _id: pkg.categoryId });

  if (body.guestCount < pkg.minGuests) {
    throw new ApiError(
      400,
      `Guest count must be at least the package minimum of ${pkg.minGuests} guests.`,
    );
  }

  const eventDate = new Date(body.eventDate);
  const pricePerPerson = roundMoney(pkg.pricePerPerson);
  const totalAmount = roundMoney(pricePerPerson * body.guestCount);
  if (!Number.isFinite(totalAmount) || totalAmount <= 0) {
    throw new ApiError(400, 'Could not calculate a valid booking amount.');
  }

  // Volume guard: an identical open request cannot be submitted twice, and one
  // customer cannot flood a manager's inbox with unlimited open requests.
  const [identicalRequest, openRequestCount] = await Promise.all([
    bookingsCol.findOne({
      customerId: req.user.id,
      packageId: pkg._id,
      eventDate,
      guestCount: body.guestCount,
      status: 'Pending',
    }),
    bookingsCol.countDocuments({ customerId: req.user.id, status: { $in: ACTIVE_BOOKING_STATUSES } }),
  ]);
  if (identicalRequest) {
    throw new ApiError(409, 'You already have an identical pending request for this package, date and guest count.');
  }
  if (openRequestCount >= 15) {
    throw new ApiError(
      429,
      'You already have 15 open booking requests. Please wait for some of them to be processed before submitting more.',
    );
  }

  const now = new Date();
  const doc = {
    bookingCode: '',
    customerId: req.user.id,
    customerName: req.user.name,
    customerEmail: req.user.email,
    customerPhone: body.contactPhone || req.user.phone || '',
    managerId: pkg.managerId,
    managerBusinessName: managerProfile.businessName || '',
    packageId: pkg._id,
    packageSnapshot: {
      packageId: safeId(pkg._id),
      packageName: pkg.name,
      packageDescription: pkg.description,
      packageImage: pkg.image,
      categoryId: safeId(pkg.categoryId),
      categoryName: categoryDoc?.name || 'Catering',
      pricePerPerson,
      minGuests: pkg.minGuests,
      additionalInfo: pkg.additionalInfo || '',
      menuItems: (pkg.menuItems || []).map((item) => ({
        name: item.name,
        description: item.description || '',
        category: item.category || 'Others',
        image: item.image || '',
      })),
    },
    eventType: body.eventType,
    eventDate,
    eventLocation: body.eventLocation,
    guestCount: body.guestCount,
    specialInstructions: body.specialInstructions || '',
    pricePerPerson,
    totalAmount,
    status: 'Pending',
    paymentStatus: 'Unpaid',
    statusHistory: [
      {
        status: 'Pending',
        changedBy: 'customer',
        changedById: req.user.id,
        changedAt: now,
        note: 'Booking request submitted',
      },
    ],
    rejectionReason: '',
    rejectedAt: null,
    acceptedAt: null,
    cancelledBy: '',
    cancellationReason: '',
    cancelledAt: null,
    completedAt: null,
    paidAt: null,
    refundedAt: null,
    createdAt: now,
    updatedAt: now,
  };

  let insertedId = null;
  for (let attempt = 0; attempt < 3 && !insertedId; attempt += 1) {
    doc.bookingCode = makeBookingCode();
    try {
      const result = await bookingsCol.insertOne(doc);
      insertedId = result.insertedId;
    } catch (error) {
      if (error?.code === 11000 && attempt < 2) continue;
      throw error;
    }
  }
  if (!insertedId) throw new ApiError(500, 'Could not create the booking. Please try again.');

  const created = { ...doc, _id: insertedId };
  const eventDateText = eventDate.toISOString().slice(0, 10);

  await notify({
    userId: pkg.managerId,
    type: 'booking_request',
    title: 'New booking request',
    message: `${req.user.name} requested "${pkg.name}" for ${body.guestCount} guests on ${eventDateText}.`,
    link: `/dashboard/manager/bookings/${insertedId}`,
  });

  const managerUser = await users.findOne({ _id: pkg.managerId }, { projection: { email: 1, name: 1 } });
  queueEmail({
    to: managerUser?.email,
    subject: `New booking request ${doc.bookingCode} — CaterPro`,
    text: `You received a new booking request from ${req.user.name} for ${pkg.name} on ${eventDateText} (${body.guestCount} guests). Total: BDT ${totalAmount}. Sign in to your manager dashboard to accept or reject it.`,
    html: emailLayout(
      'New booking request received',
      [
        `Hello ${managerProfile.businessName || 'Partner'},`,
        `${req.user.name} has requested "${pkg.name}" for ${body.guestCount} guests on ${eventDateText}.`,
        `Event type: ${body.eventType}`,
        `Location: ${body.eventLocation}`,
        `Total booking amount: BDT ${totalAmount.toLocaleString('en-US')}`,
        'Sign in to your dashboard to accept or reject this request. No payment is required to confirm.',
      ],
      `/dashboard/manager/bookings/${insertedId}`,
    ),
  });

  return ok(
    res,
    serializeBooking(created, {
      canCancel: true,
      canPay: false,
      canReview: false,
      hasReview: false,
      transactions: [],
    }),
    201,
  );
});

app.post('/api/bookings/:id/review', formLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const bookingId = new ObjectId(id);
  const body = parse(reviewCreateSchema, req.body);

  const booking = await bookingsCol.findOne({ _id: bookingId, customerId: req.user.id });
  if (!booking) throw new ApiError(404, 'Booking not found.');
  if (booking.status !== 'Completed') {
    throw new ApiError(409, 'You can review a catering service only after the event is completed.');
  }
  if (booking.paymentStatus !== 'Paid') {
    throw new ApiError(409, 'Please complete the full payment before submitting a review.');
  }

  const existing = await reviewsCol.findOne({ bookingId });
  if (existing) throw new ApiError(409, 'You have already reviewed this booking.');

  const now = new Date();
  const doc = {
    bookingId,
    packageId: optionObjectId(booking.packageId, 'packageId'),
    managerId: booking.managerId,
    customerId: req.user.id,
    customerName: req.user.name,
    customerImage: req.user.image || '',
    packageName: booking.packageSnapshot?.packageName || '',
    managerBusinessName: booking.managerBusinessName || '',
    rating: body.rating,
    comment: body.comment,
    createdAt: now,
    updatedAt: now,
  };

  let result;
  try {
    result = await reviewsCol.insertOne(doc);
  } catch (error) {
    if (error?.code === 11000) throw new ApiError(409, 'You have already reviewed this booking.');
    throw error;
  }

  await notify({
    userId: booking.managerId,
    type: 'new_review',
    title: 'New customer review',
    message: `${req.user.name} rated "${doc.packageName}" ${body.rating}/5.`,
    link: '/dashboard/manager/packages',
  });

  return ok(res, serializeReview({ ...doc, _id: result.insertedId }), 201);
});

app.post('/api/bookings/:id/report', formLimiter, requireAuth, async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const bookingId = new ObjectId(id);
  const body = parse(reportCreateSchema, req.body);

  const booking = await bookingsCol.findOne({ _id: bookingId });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  const isOwnerCustomer = booking.customerId === req.user.id;
  const isOwnerManager = booking.managerId === req.user.id;
  if (!isOwnerCustomer && !isOwnerManager && req.user.role !== ROLES.ADMIN) {
    throw new ApiError(403, 'You can only report an issue on your own booking.');
  }

  const existingOpen = await reportsCol.findOne({ bookingId, reportedBy: req.user.id, status: 'Open' });
  if (existingOpen) throw new ApiError(409, 'You already have an open report for this booking.');

  const now = new Date();
  const doc = {
    bookingId,
    bookingCode: booking.bookingCode,
    reportedBy: req.user.id,
    reporterRole: req.user.role,
    reporterName: req.user.name,
    reason: body.reason,
    details: body.details,
    status: 'Open',
    adminNote: '',
    resolvedBy: '',
    resolvedAt: null,
    createdAt: now,
    updatedAt: now,
  };
  const result = await reportsCol.insertOne(doc);

  await notifyAdmins({
    type: 'booking_report',
    title: 'Booking issue reported',
    message: `${req.user.name} reported an issue on booking ${booking.bookingCode}: ${body.reason}`,
    link: '/dashboard/admin/bookings',
  });

  return ok(
    res,
    {
      id: safeId(result.insertedId),
      bookingId: safeId(bookingId),
      bookingCode: booking.bookingCode,
      reason: doc.reason,
      details: doc.details,
      status: doc.status,
      createdAt: doc.createdAt,
    },
    201,
  );
});

function buildQuotationPdf({ booking }) {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({
        size: 'A4',
        margin: 50,
        info: {
          Title: `CaterPro Catering Quotation ${booking.bookingCode}`,
          Author: 'CaterPro',
          Subject: 'Approved Catering Quotation',
        },
      });
      const chunks = [];
      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);

      const GREEN = '#14532d';
      const GOLD = '#b45309';
      const DARK = '#0f172a';
      const SLATE = '#334155';
      const MUTED = '#64748b';
      const LINE = '#e2e8f0';
      const pageWidth = doc.page.width - 100;
      let y = 0;

      const ensureSpace = (needed = 70) => {
        if (y + needed > doc.page.height - 70) {
          doc.addPage();
          y = 56;
        }
      };
      const drawLabelValue = (label, value, x, width) => {
        doc.font('Helvetica-Bold').fontSize(8.5).fillColor(MUTED).text(label.toUpperCase(), x, y, { width });
        doc.moveDown(0.25);
        doc.font('Helvetica').fontSize(10.5).fillColor(DARK).text(String(value || '—'), x, doc.y, { width });
      };

      // Header band
      doc.rect(0, 0, doc.page.width, 112).fill(GREEN);
      doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(28).text('CaterPro', 50, 34);
      doc.font('Helvetica').fontSize(10).fillColor('#bbf7d0').text('Catering Service Management Platform', 50, 72);
      doc.font('Helvetica-Bold').fontSize(12).fillColor('#fde68a').text('CATERING QUOTATION', 330, 44, {
        width: 215,
        align: 'right',
      });
      doc.font('Helvetica').fontSize(9.5).fillColor('#ffffff').text(booking.bookingCode, 330, 64, {
        width: 215,
        align: 'right',
      });
      doc.fontSize(9).fillColor('#d1fae5').text(new Date(booking.createdAt).toLocaleDateString('en-GB'), 330, 80, {
        width: 215,
        align: 'right',
      });

      y = 136;
      doc.font('Helvetica-Bold').fontSize(9).fillColor(GOLD).text('APPROVED BOOKING QUOTATION', 50, y);
      y += 20;
      doc.font('Helvetica-Bold').fontSize(19).fillColor(DARK).text(booking.packageSnapshot?.packageName || 'Catering Package', 50, y, {
        width: pageWidth,
      });
      y = doc.y + 8;
      doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text(
        `Booking status: ${booking.status}   |   Payment status: ${booking.paymentStatus}   |   Payment terms: Full payment after service completion`,
        50,
        y,
        { width: pageWidth },
      );
      y = doc.y + 18;

      // Customer & manager cards
      const cardWidth = (pageWidth - 16) / 2;
      const cardTop = y;
      doc.roundedRect(50, cardTop, cardWidth, 86, 8).fillAndStroke('#f8fafc', LINE);
      doc.roundedRect(50 + cardWidth + 16, cardTop, cardWidth, 86, 8).fillAndStroke('#f8fafc', LINE);
      doc.font('Helvetica-Bold').fontSize(8.5).fillColor(GOLD).text('PREPARED FOR', 64, cardTop + 14, { width: cardWidth - 28 });
      doc.font('Helvetica-Bold').fontSize(11).fillColor(DARK).text(booking.customerName || 'Customer', 64, cardTop + 32, { width: cardWidth - 28 });
      doc.font('Helvetica').fontSize(9.5).fillColor(SLATE).text(booking.customerEmail || '', 64, cardTop + 49, { width: cardWidth - 28 });
      doc.font('Helvetica').fontSize(9.5).fillColor(SLATE).text(booking.customerPhone || '', 64, cardTop + 63, { width: cardWidth - 28 });

      const rightX = 50 + cardWidth + 30;
      doc.font('Helvetica-Bold').fontSize(8.5).fillColor(GOLD).text('CATERING PARTNER', rightX, cardTop + 14, { width: cardWidth - 28 });
      doc.font('Helvetica-Bold').fontSize(11).fillColor(DARK).text(booking.managerBusinessName || 'CaterPro Partner', rightX, cardTop + 32, { width: cardWidth - 28 });
      doc.font('Helvetica').fontSize(9.5).fillColor(SLATE).text(`Package category: ${booking.packageSnapshot?.categoryName || 'Catering'}`, rightX, cardTop + 49, { width: cardWidth - 28 });
      doc.font('Helvetica').fontSize(9.5).fillColor(SLATE).text(`Quotation ref: ${booking.bookingCode}`, rightX, cardTop + 63, { width: cardWidth - 28 });

      y = cardTop + 106;

      // Event details
      doc.font('Helvetica-Bold').fontSize(12).fillColor(DARK).text('Event Details', 50, y);
      y = doc.y + 12;
      const colWidth = (pageWidth - 20) / 3;
      drawLabelValue('Event type', booking.eventType, 50, colWidth);
      drawLabelValue('Event date', new Date(booking.eventDate).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }), 50 + colWidth + 10, colWidth);
      drawLabelValue('Guest count', `${booking.guestCount} guests`, 50 + (colWidth + 10) * 2, colWidth);
      y += 58;
      drawLabelValue('Event location', booking.eventLocation, 50, pageWidth);
      y += 58;
      drawLabelValue('Special instructions', booking.specialInstructions || 'None', 50, pageWidth);
      y += 66;

      doc.moveTo(50, y).lineTo(50 + pageWidth, y).strokeColor(LINE).lineWidth(1).stroke();
      y += 18;

      // Included menu items
      ensureSpace(90);
      doc.font('Helvetica-Bold').fontSize(12).fillColor(DARK).text('Package & Included Menu Items', 50, y);
      y = doc.y + 10;
      if (booking.packageSnapshot?.packageDescription) {
        doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text(booking.packageSnapshot.packageDescription, 50, y, { width: pageWidth });
        y = doc.y + 10;
      }
      const menuItems = booking.packageSnapshot?.menuItems || [];
      menuItems.forEach((item, index) => {
        ensureSpace(50);
        doc.font('Helvetica-Bold').fontSize(10).fillColor(DARK).text(`${index + 1}. ${item.name}`, 52, y, { width: pageWidth - 2 });
        y = doc.y + 2;
        doc.font('Helvetica-Oblique').fontSize(8.5).fillColor(GOLD).text(item.category || 'Others', 64, y);
        y = doc.y + 2;
        doc.font('Helvetica').fontSize(9).fillColor(SLATE).text(item.description || '', 64, y, { width: pageWidth - 16 });
        y = doc.y + 9;
      });
      if (!menuItems.length) {
        doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text('Menu items are listed in your booking details.', 50, y);
        y = doc.y + 12;
      }

      if (booking.packageSnapshot?.additionalInfo) {
        ensureSpace(60);
        doc.font('Helvetica-Bold').fontSize(9).fillColor(MUTED).text('ADDITIONAL INFORMATION', 50, y);
        y = doc.y + 3;
        doc.font('Helvetica').fontSize(9).fillColor(SLATE).text(booking.packageSnapshot.additionalInfo, 50, y, { width: pageWidth });
        y = doc.y + 10;
      }

      // Pricing box
      ensureSpace(170);
      y += 6;
      doc.moveTo(50, y).lineTo(50 + pageWidth, y).strokeColor(LINE).lineWidth(1).stroke();
      y += 18;
      doc.font('Helvetica-Bold').fontSize(12).fillColor(DARK).text('Pricing Summary', 50, y);
      y += 24;

      const priceRows = [
        ['Package price per person', `BDT ${Number(booking.pricePerPerson).toLocaleString('en-US')}`],
        ['Number of guests', `${booking.guestCount}`],
        ['Total booking amount', `BDT ${Number(booking.totalAmount).toLocaleString('en-US')}`],
      ];
      priceRows.forEach(([label, value], index) => {
        const isTotal = index === priceRows.length - 1;
        if (isTotal) {
          doc.roundedRect(50, y - 6, pageWidth, 34, 7).fill('#f0fdf4');
          doc.font('Helvetica-Bold').fontSize(12).fillColor(GREEN);
        } else {
          doc.font('Helvetica').fontSize(10.5).fillColor(SLATE);
        }
        doc.text(label, 64, y, { width: pageWidth - 150 });
        doc.text(value, 50 + pageWidth - 200, y, { width: 186, align: 'right' });
        y += isTotal ? 38 : 24;
      });

      y += 8;
      doc.font('Helvetica-Bold').fontSize(9).fillColor(MUTED).text('PAYMENT TERMS', 50, y);
      y = doc.y + 4;
      doc.font('Helvetica').fontSize(9.2).fillColor(SLATE).text(
        'CaterPro follows a Pay After Service Completion model. The full quoted amount becomes payable online only after the catering manager marks the event as Completed. No advance, partial payment, negotiation, or extra quotation is involved. The server recalculates the total as package price per person × guest count.',
        50,
        y,
        { width: pageWidth, lineGap: 2.5 },
      );
      y = doc.y + 24;

      // Footer
      doc.moveTo(50, doc.page.height - 62).lineTo(50 + pageWidth, doc.page.height - 62).strokeColor(LINE).lineWidth(1).stroke();
      doc.font('Helvetica').fontSize(8.5).fillColor(MUTED).text(
        `Generated by CaterPro on ${new Date().toLocaleString('en-GB')}  •  ${booking.bookingCode}  •  This is a system-generated quotation.`,
        50,
        doc.page.height - 48,
        { width: pageWidth, align: 'center' },
      );

      doc.end();
    } catch (error) {
      reject(error);
    }
  });
}

app.get('/api/bookings/:id/quotation', requireAuth, async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const booking = await bookingsCol.findOne({ _id: new ObjectId(id) });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  const isCustomer = booking.customerId === req.user.id;
  const isManager = booking.managerId === req.user.id;
  if (!isCustomer && !isManager && req.user.role !== ROLES.ADMIN) {
    throw new ApiError(403, 'You do not have permission to access this quotation.');
  }
  if (!ACCEPTED_EVENT_STATUSES.includes(booking.status)) {
    throw new ApiError(409, 'A quotation is available only after the booking request has been confirmed.');
  }

  const pdfBuffer = await buildQuotationPdf({ booking });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="CaterPro-Quotation-${booking.bookingCode}.pdf"`);
  res.setHeader('Content-Length', pdfBuffer.length);
  res.setHeader('Cache-Control', 'no-store');
  return res.send(pdfBuffer);
});

/* ============================================================================
 * 15. CUSTOMER DASHBOARD APIs
 * ========================================================================== */

app.get('/api/customer/overview', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const customerId = req.user.id;
  const monthKeys = lastNMonthKeys(12);
  const monthStart = startOfMonthsAgo(12);

  const [[bookingFacets], [paymentFacets], recentBookings, nextEvents, monthlySpendRows] = await Promise.all([
    bookingsCol
      .aggregate([
        { $match: { customerId } },
        {
          $facet: {
            totals: [
              {
                $group: {
                  _id: null,
                  totalBookings: { $sum: 1 },
                  pendingRequests: { $sum: { $cond: [{ $eq: ['$status', 'Pending'] }, 1, 0] } },
                  confirmedBookings: { $sum: { $cond: [{ $in: ['$status', CONFIRMED_LIKE_STATUSES] }, 1, 0] } },
                  completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
                  awaitingPaymentCount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        1,
                        0,
                      ],
                    },
                  },
                  awaitingPaymentAmount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        '$totalAmount',
                        0,
                      ],
                    },
                  },
                },
              },
            ],
            byStatus: [{ $group: { _id: '$status', count: { $sum: 1 } } }],
            byPaymentStatus: [{ $group: { _id: '$paymentStatus', count: { $sum: 1 } } }],
          },
        },
      ])
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { customerId } },
        {
          $facet: {
            paid: [
              { $match: { status: 'Paid' } },
              { $group: { _id: null, totalAmountPaid: { $sum: '$amount' }, successfulTransactions: { $sum: 1 } } },
            ],
            byStatus: [{ $group: { _id: '$status', count: { $sum: 1 }, amount: { $sum: '$amount' } } }],
          },
        },
      ])
      .toArray(),
    bookingsCol.find({ customerId }).sort({ createdAt: -1 }).limit(5).toArray(),
    bookingsCol
      .find({
        customerId,
        status: { $in: ['Confirmed', 'Preparation', 'In Progress'] },
        eventDate: { $gte: new Date() },
      })
      .sort({ eventDate: 1 })
      .limit(1)
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { customerId, status: 'Paid', paidAt: { $gte: monthStart } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m', date: '$paidAt', timezone: 'UTC' } },
            amount: { $sum: '$amount' },
            transactions: { $sum: 1 },
          },
        },
      ])
      .toArray(),
  ]);

  const totals = bookingFacets?.totals?.[0] || {
    totalBookings: 0,
    pendingRequests: 0,
    confirmedBookings: 0,
    completedEvents: 0,
    awaitingPaymentCount: 0,
    awaitingPaymentAmount: 0,
  };

  const bookingPaymentByStatus = Object.fromEntries(PAYMENT_STATUSES.map((status) => [status, 0]));
  for (const row of bookingFacets?.byPaymentStatus || []) {
    if (row._id in bookingPaymentByStatus) bookingPaymentByStatus[row._id] = row.count;
  }
  const transactionByStatus = Object.fromEntries(TRANSACTION_STATUSES.map((status) => [status, { count: 0, amount: 0 }]));
  for (const row of paymentFacets?.byStatus || []) {
    if (transactionByStatus[row._id]) {
      transactionByStatus[row._id] = { count: row.count, amount: roundMoney(row.amount) };
    }
  }
  const paidTotals = paymentFacets?.paid?.[0] || { totalAmountPaid: 0, successfulTransactions: 0 };

  return ok(res, {
    stats: {
      totalBookings: totals.totalBookings,
      pendingRequests: totals.pendingRequests,
      confirmedBookings: totals.confirmedBookings,
      completedEvents: totals.completedEvents,
      awaitingPaymentCount: totals.awaitingPaymentCount,
      awaitingPaymentAmount: roundMoney(totals.awaitingPaymentAmount),
      totalAmountPaid: roundMoney(paidTotals.totalAmountPaid || 0),
      successfulTransactions: paidTotals.successfulTransactions || 0,
    },
    bookingStatusDistribution: (bookingFacets?.byStatus || []).map((row) => ({ status: row._id, count: row.count })),
    paymentStatusDistribution: PAYMENT_STATUSES.map((status) => ({
      paymentStatus: status,
      count: bookingPaymentByStatus[status],
    })),
    transactionStatusDistribution: TRANSACTION_STATUSES.map((status) => ({
      status,
      count: transactionByStatus[status].count,
      amount: transactionByStatus[status].amount,
    })),
    monthlySpending: fillMonthlySeries(monthKeys, monthlySpendRows, (month, row) => ({
      month,
      amount: roundMoney(row.amount || 0),
      transactions: row.transactions || 0,
    })),
    recentBookings: recentBookings.map((booking) => serializeBooking(booking)),
    nextEvent: nextEvents[0] ? serializeBooking(nextEvents[0]) : null,
  });
});

app.get('/api/customer/bookings', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const q = parse(customerBookingListQuerySchema, req.query);
  const filter = bookingFilterFromQuery(q, { customerId: req.user.id });
  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    bookingsCol.find(filter).sort(bookingSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    bookingsCol.countDocuments(filter),
  ]);
  return ok(
    res,
    docs.map((booking) =>
      serializeBooking(booking, {
        canCancel: booking.status === 'Pending',
        canPay: booking.status === 'Completed' && !['Paid', 'Refunded'].includes(booking.paymentStatus),
      }),
    ),
    200,
    { pagination: paginationMeta(total, q.page, q.limit) },
  );
});

app.get('/api/customer/bookings/:id', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const booking = await bookingsCol.findOne({ _id: new ObjectId(id), customerId: req.user.id });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  const [txnDocs, review] = await Promise.all([
    transactionsCol.find({ bookingId: booking._id }).sort({ createdAt: -1 }).toArray(),
    reviewsCol.findOne({ bookingId: booking._id }),
  ]);

  return ok(
    res,
    serializeBooking(booking, {
      canCancel: booking.status === 'Pending',
      canPay: booking.status === 'Completed' && !['Paid', 'Refunded'].includes(booking.paymentStatus),
      canReview: booking.status === 'Completed' && booking.paymentStatus === 'Paid' && !review,
      hasReview: Boolean(review),
      transactions: txnDocs.map(serializeTransaction),
    }),
  );
});

app.patch('/api/customer/bookings/:id/cancel', formLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const bookingId = new ObjectId(id);
  const booking = await bookingsCol.findOne({ _id: bookingId, customerId: req.user.id });
  if (!booking) throw new ApiError(404, 'Booking not found.');
  if (booking.status !== 'Pending') {
    throw new ApiError(409, `Only pending booking requests can be cancelled. This booking is ${booking.status}.`);
  }

  const now = new Date();
  const updated = await bookingsCol.findOneAndUpdate(
    { _id: bookingId, customerId: req.user.id, status: 'Pending' },
    {
      $set: {
        status: 'Cancelled',
        cancelledBy: 'customer',
        cancellationReason: 'Cancelled by customer before confirmation',
        cancelledAt: now,
        updatedAt: now,
      },
      $push: {
        statusHistory: {
          status: 'Cancelled',
          changedBy: 'customer',
          changedById: req.user.id,
          changedAt: now,
          note: 'Booking request cancelled by customer',
        },
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(409, 'This booking request has already been processed.');

  await notify({
    userId: booking.managerId,
    type: 'booking_cancelled',
    title: 'Booking request cancelled',
    message: `${req.user.name} cancelled the pending booking ${booking.bookingCode}.`,
    link: `/dashboard/manager/bookings/${bookingId}`,
  });

  return ok(
    res,
    serializeBooking(updated, {
      canCancel: false,
      canPay: false,
      canReview: false,
      hasReview: false,
      transactions: [],
    }),
  );
});

app.get('/api/customer/payments', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const q = parse(paymentListQuerySchema, req.query);
  const baseMatch = { customerId: req.user.id };
  const filter = transactionFilterFromQuery(q, baseMatch);
  const skip = (q.page - 1) * q.limit;
  const [docs, total, summary] = await Promise.all([
    transactionsCol.find(filter).sort(transactionSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    transactionsCol.countDocuments(filter),
    summarizeTransactions(baseMatch),
  ]);
  return ok(res, docs.map(serializeTransaction), 200, {
    pagination: paginationMeta(total, q.page, q.limit),
    summary,
  });
});

/* ============================================================================
 * 16. WISHLIST (optional feature for customers)
 * ========================================================================== */

app.get('/api/wishlist', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const rows = await wishlistsCol.find({ userId: req.user.id }).sort({ createdAt: -1 }).toArray();
  if (!rows.length) return ok(res, [], 200, { total: 0 });

  const packageIds = rows.map((row) => row.packageId).filter(Boolean);
  const activeIds = await getActiveManagerIds();
  const docs = await packagesCol
    .find({
      _id: { $in: packageIds },
      isPublished: true,
      isDeleted: { $ne: true },
      managerId: { $in: activeIds },
    })
    .toArray();
  const decorated = await decoratePackageDocs(docs, { managerMode: 'summary' });
  const byId = new Map(decorated.map((pkg) => [pkg.id, pkg]));
  const items = [];
  for (const row of rows) {
    const pkg = byId.get(safeId(row.packageId));
    if (pkg) items.push({ ...pkg, addedToWishlistAt: row.createdAt });
  }
  return ok(res, items, 200, { total: items.length });
});

app.post('/api/wishlist/:packageId', formLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const packageId = toObjectId(req.params.packageId, 'package id');
  await findPublicPackageOrThrow(packageId);

  const now = new Date();
  const result = await wishlistsCol.updateOne(
    { userId: req.user.id, packageId },
    { $setOnInsert: { userId: req.user.id, packageId, createdAt: now } },
    { upsert: true },
  );
  return ok(
    res,
    { packageId: safeId(packageId), saved: true },
    result.upsertedCount ? 201 : 200,
  );
});

app.delete('/api/wishlist/:packageId', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const packageId = toObjectId(req.params.packageId, 'package id');
  const result = await wishlistsCol.deleteOne({ userId: req.user.id, packageId });
  if (!result.deletedCount) throw new ApiError(404, 'This package is not in your wishlist.');
  return ok(res, { packageId: safeId(packageId), saved: false });
});

/* ============================================================================
 * 17. PAYMENTS — SSLCommerz (initiate, server-side verification, IPN, callbacks)
 * ========================================================================== */

function appendQueryParams(baseUrl, params) {
  const url = new URL(baseUrl);
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
  }
  return url.toString();
}

async function failActivePayment(transaction, nextStatus, reason) {
  const now = new Date();
  const updated = await transactionsCol.findOneAndUpdate(
    { _id: transaction._id, status: 'Pending' },
    {
      $set: {
        status: nextStatus,
        failureReason: reason,
        failedAt: now,
        updatedAt: now,
      },
      $unset: { activeKey: '' },
    },
    { returnDocument: 'after' },
  );
  if (updated) {
    // Only move the booking from Pending -> Failed. Never touch a Paid booking.
    await bookingsCol.updateOne(
      { _id: transaction.bookingId, paymentStatus: 'Pending' },
      { $set: { paymentStatus: 'Failed', updatedAt: now } },
    );
  }
  return updated;
}

async function validateSslPayment(valId) {
  const url = new URL(`${SSL_BASE_URL}/validator/api/validationserverAPI.php`);
  url.searchParams.set('val_id', valId);
  url.searchParams.set('store_id', SSL_STORE_ID);
  url.searchParams.set('store_passwd', SSL_STORE_PASSWORD);
  url.searchParams.set('format', 'json');

  const response = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw new Error(`SSLCommerz validator returned HTTP ${response.status}`);
  return response.json();
}

/**
 * Verifies a payment exclusively with SSLCommerz's validation API. Amount, currency,
 * transaction id and status are all checked before a booking can ever become Paid.
 * Returns { status: 'paid' | 'failed' | 'not_found', reason?, transaction?, booking? }.
 * Network errors are thrown so callbacks can leave the transaction Pending for IPN retry.
 */
async function finalizePayment(tranId, valId) {
  if (!PAYMENT_CONFIGURED) throw new ApiError(503, buildVerificationMissingMessage());

  const transaction = await transactionsCol.findOne({ transactionId: tranId });
  if (!transaction) return { status: 'not_found', reason: 'Transaction not found.' };
  if (transaction.status === 'Paid') return { status: 'paid', transaction };
  if (transaction.status !== 'Pending') {
    // A captured payment must never be dropped just because a browser fail/cancel
    // callback (or an admin action) moved the record out of Pending first: the
    // gateway is still consulted below, and a valid result recovers it to Paid.
    if (!['Failed', 'Cancelled'].includes(transaction.status)) {
      return { status: 'failed', reason: `Transaction is ${transaction.status}.`, transaction };
    }
  }

  if (!valId) {
    // Never mutate a payment from a request that carries no validation id — an
    // unauthenticated callback must not be able to cancel a pending payment.
    console.warn(`[payment] Ignoring verification request for ${transaction.transactionId}: no validation id.`);
    return { status: 'failed', reason: 'Missing payment validation id.' };
  }

  const validation = await validateSslPayment(valId);
  const gatewayStatus = String(validation?.status || '').toUpperCase();
  const amountMatches = Math.abs(Number(validation?.amount) - Number(transaction.amount)) < 0.01;
  const currencyMatches = String(validation?.currency || '').toUpperCase() === 'BDT';
  const tranMatches = String(validation?.tran_id || '') === transaction.transactionId;

  if (!tranMatches) {
    // The validation id was issued for a different transaction. Ignore it
    // completely instead of failing a payment it has nothing to do with.
    console.warn(`[payment] Ignoring a validation id issued for another transaction (expected ${transaction.transactionId}).`);
    return { status: 'ignored', reason: 'Validation id does not match this transaction.', transaction };
  }

  if (!['VALID', 'VALIDATED'].includes(gatewayStatus) || !amountMatches || !currencyMatches) {
    console.warn(
      `[payment] Verification rejected for ${transaction.transactionId}: status=${gatewayStatus || 'unknown'}, amountMatch=${amountMatches}, currencyMatch=${currencyMatches}, tranMatch=${tranMatches}`,
    );
    // Only a genuine gateway rejection may fail a payment that is still Pending.
    if (transaction.status === 'Pending') {
      await failActivePayment(transaction, 'Failed', 'SSLCommerz verification failed');
    }
    return { status: 'failed', reason: 'Payment verification failed.', transaction };
  }

  const now = new Date();
  // Atomic claim: only one callback/IPN can turn the record into Paid, and a
  // record marked Failed/Cancelled by an unauthenticated callback is recovered
  // here once the gateway confirms the money was actually taken.
  const paidTransaction = await transactionsCol.findOneAndUpdate(
    { _id: transaction._id, status: { $in: ['Pending', 'Failed', 'Cancelled'] } },
    {
      $set: {
        status: 'Paid',
        valId: String(validation.val_id || valId),
        bankTranId: String(validation.bank_tran_id || ''),
        cardType: String(validation.card_type || ''),
        cardNo: maskCardNumber(validation.card_no),
        storeAmount: Number(validation.store_amount) || transaction.amount,
        gatewayStatus,
        paidAt: now,
        failureReason: '',
        updatedAt: now,
      },
    },
    { returnDocument: 'after' },
  );

  if (!paidTransaction) {
    const latest = await transactionsCol.findOne({ _id: transaction._id });
    if (latest?.status === 'Paid') return { status: 'paid', transaction: latest };
    return { status: 'failed', reason: 'Payment is no longer pending.', transaction: latest };
  }

  if (transaction.status !== 'Pending') {
    console.warn(
      `[payment] Recovered ${transaction.transactionId} from ${transaction.status} to Paid after gateway confirmation.`,
    );
  }

  // This booking is settled: release any other still-pending payment attempt for
  // the same booking so a second transaction can never complete as well.
  await transactionsCol.updateMany(
    { bookingId: transaction.bookingId, _id: { $ne: transaction._id }, status: 'Pending' },
    {
      $set: {
        status: 'Failed',
        failureReason: 'Another payment for this booking was already verified',
        failedAt: now,
        updatedAt: now,
      },
      $unset: { activeKey: '' },
    },
  );

  // The booking must be Completed and not already Paid. This blocks payment before service
  // completion and also prevents a duplicate successful payment.
  const booking = await bookingsCol.findOneAndUpdate(
    { _id: transaction.bookingId, status: 'Completed', paymentStatus: { $in: AWAITING_PAYMENT_STATUSES } },
    { $set: { paymentStatus: 'Paid', paidAt: now, refundedAt: null, updatedAt: now } },
    { returnDocument: 'after' },
  );

  if (!booking) {
    // Extremely rare race (e.g. admin cancelled the booking while the gateway was completing).
    // Keep an auditable record and release the payment lock for manual refund handling.
    console.error(
      `[payment] CRITICAL: transaction ${transaction.transactionId} was paid but booking ${safeId(transaction.bookingId)} was not eligible. Marking transaction Refunded for manual review.`,
    );
    await transactionsCol.updateOne(
      { _id: transaction._id, status: 'Paid' },
      {
        $set: {
          status: 'Refunded',
          failureReason: 'Booking was not eligible when payment completed; refund required',
          refundedAt: now,
          updatedAt: now,
        },
        $unset: { activeKey: '' },
      },
    );
    await bookingsCol.updateOne(
      { _id: transaction.bookingId, paymentStatus: 'Pending' },
      { $set: { paymentStatus: 'Failed', updatedAt: now } },
    );
    return { status: 'failed', reason: 'Booking is not eligible for payment.' };
  }

  const bookingIdText = safeId(booking._id);
  await Promise.allSettled([
    notify({
      userId: booking.customerId,
      type: 'payment_success',
      title: 'Payment successful',
      message: `Your payment of BDT ${Number(paidTransaction.amount).toLocaleString('en-US')} for booking ${booking.bookingCode} was verified successfully.`,
      link: `/dashboard/customer/bookings/${bookingIdText}`,
    }),
    notify({
      userId: booking.managerId,
      type: 'payment_received',
      title: 'Payment received',
      message: `Payment of BDT ${Number(paidTransaction.amount).toLocaleString('en-US')} for booking ${booking.bookingCode} has been verified.`,
      link: '/dashboard/manager/payments',
    }),
  ]);

  const managerUser = await users.findOne({ _id: booking.managerId }, { projection: { email: 1, name: 1 } });
  const amountText = Number(paidTransaction.amount).toLocaleString('en-US');
  queueEmail({
    to: booking.customerEmail,
    subject: `Payment confirmed for booking ${booking.bookingCode} — CaterPro`,
    text: `We received BDT ${amountText} for booking ${booking.bookingCode}. Transaction ID: ${paidTransaction.transactionId}. Thank you for choosing CaterPro.`,
    html: emailLayout(
      'Payment confirmed',
      [
        `Hello ${booking.customerName || 'there'},`,
        `Your payment of BDT ${amountText} for booking ${booking.bookingCode} has been verified successfully.`,
        `Transaction ID: ${paidTransaction.transactionId}`,
        'Thank you for choosing CaterPro. We would love to hear your feedback — you can now leave a review from your booking details.',
      ],
      `/dashboard/customer/bookings/${bookingIdText}`,
    ),
  });
  queueEmail({
    to: managerUser?.email,
    subject: `Payment received for booking ${booking.bookingCode} — CaterPro`,
    text: `BDT ${amountText} has been paid and verified for booking ${booking.bookingCode}.`,
    html: emailLayout(
      'Customer payment received',
      [
        `Hello ${booking.managerBusinessName || managerUser?.name || 'Partner'},`,
        `BDT ${amountText} has been paid and verified for booking ${booking.bookingCode}.`,
        `Transaction ID: ${paidTransaction.transactionId}`,
      ],
      '/dashboard/manager/payments',
    ),
  });

  return { status: 'paid', transaction: paidTransaction, booking };
}

app.post('/api/payments/initiate', paymentLimiter, requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const body = parse(z.object({ bookingId: objectIdString }), req.body);
  if (!PAYMENT_CONFIGURED) throw new ApiError(503, buildVerificationMissingMessage());

  const bookingId = new ObjectId(body.bookingId);
  const booking = await bookingsCol.findOne({ _id: bookingId, customerId: req.user.id });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  // Payment is strictly pay-after-service: only Completed bookings can be paid.
  if (booking.status !== 'Completed') {
    throw new ApiError(
      409,
      'Payment becomes available only after the catering manager marks the event as Completed.',
    );
  }
  if (booking.paymentStatus === 'Paid') throw new ApiError(409, 'This booking has already been paid.');
  if (booking.paymentStatus === 'Refunded') {
    throw new ApiError(409, 'This booking payment was refunded and cannot be paid again online.');
  }

  const now = new Date();
  const activeTransaction = await transactionsCol.findOne({
    bookingId,
    status: { $in: ['Pending', 'Paid'] },
  });

  if (activeTransaction?.status === 'Paid') {
    throw new ApiError(409, 'This booking has already been paid.');
  }

  if (activeTransaction?.status === 'Pending') {
    const ageMs = Date.now() - new Date(activeTransaction.createdAt).getTime();
    const hasUrl = Boolean(activeTransaction.gatewayRedirectUrl);
    const maxAgeMs = (hasUrl ? PAYMENT_SESSION_MINUTES : 2) * 60 * 1000;

    if (ageMs < maxAgeMs) {
      if (!hasUrl) {
        throw new ApiError(409, 'Your payment is already being initialized. Please try again in a moment.');
      }
      // Resume the existing, still-valid gateway session instead of double-charging.
      await bookingsCol.updateOne(
        { _id: bookingId, paymentStatus: { $ne: 'Paid' } },
        { $set: { paymentStatus: 'Pending', updatedAt: now } },
      );
      return ok(res, {
        transactionId: activeTransaction.transactionId,
        bookingId: safeId(bookingId),
        amount: activeTransaction.amount,
        currency: 'BDT',
        paymentUrl: activeTransaction.gatewayRedirectUrl,
        reused: true,
      });
    }

    await failActivePayment(activeTransaction, 'Failed', 'Payment session expired before completion');
  }

  const transactionId = makeTransactionId();
  const transactionDoc = {
    transactionId,
    bookingId,
    bookingCode: booking.bookingCode,
    customerId: req.user.id,
    customerName: booking.customerName,
    customerEmail: booking.customerEmail,
    managerId: booking.managerId,
    managerBusinessName: booking.managerBusinessName,
    amount: roundMoney(booking.totalAmount), // server-calculated amount only
    currency: 'BDT',
    paymentMethod: 'SSLCommerz',
    provider: 'sslcommerz',
    status: 'Pending',
    activeKey: safeId(bookingId), // unique sparse index -> one Pending/Paid payment per booking
    gatewaySessionKey: '',
    gatewayRedirectUrl: '',
    valId: '',
    bankTranId: '',
    cardType: '',
    cardNo: '',
    gatewayStatus: '',
    failureReason: '',
    refundReason: '',
    refundReference: '',
    refundedBy: '',
    paidAt: null,
    failedAt: null,
    refundedAt: null,
    createdAt: now,
    updatedAt: now,
  };

  let insertedTransaction = null;
  try {
    const result = await transactionsCol.insertOne(transactionDoc);
    insertedTransaction = { ...transactionDoc, _id: result.insertedId };
  } catch (error) {
    if (error?.code === 11000) {
      const blocker = await transactionsCol.findOne({ bookingId, status: { $in: ['Pending', 'Paid'] } });
      if (blocker?.status === 'Paid') throw new ApiError(409, 'This booking has already been paid.');
      if (blocker?.gatewayRedirectUrl) {
        return ok(res, {
          transactionId: blocker.transactionId,
          bookingId: safeId(bookingId),
          amount: blocker.amount,
          currency: 'BDT',
          paymentUrl: blocker.gatewayRedirectUrl,
          reused: true,
        });
      }
      throw new ApiError(409, 'A payment for this booking is already being initialized. Please try again in a moment.');
    }
    throw error;
  }

  const lock = await bookingsCol.updateOne(
    {
      _id: bookingId,
      customerId: req.user.id,
      status: 'Completed',
      paymentStatus: { $in: ['Unpaid', 'Failed', 'Pending'] },
    },
    { $set: { paymentStatus: 'Pending', updatedAt: now } },
  );

  if (!lock.matchedCount) {
    await transactionsCol.updateOne(
      { _id: insertedTransaction._id, status: 'Pending' },
      {
        $set: {
          status: 'Failed',
          failureReason: 'Booking was not eligible for payment',
          failedAt: now,
          updatedAt: now,
        },
        $unset: { activeKey: '' },
      },
    );
    const latestBooking = await bookingsCol.findOne({ _id: bookingId });
    if (latestBooking?.paymentStatus === 'Paid') throw new ApiError(409, 'This booking has already been paid.');
    throw new ApiError(409, 'This booking is no longer eligible for payment.');
  }

  const successUrl = `${SERVER_URL}/api/payments/callback/success`;
  const failUrl = `${SERVER_URL}/api/payments/callback/fail`;
  const cancelUrl = `${SERVER_URL}/api/payments/callback/cancel`;
  const ipnUrl = `${SERVER_URL}/api/payments/ipn`;

  const form = new URLSearchParams({
    store_id: SSL_STORE_ID,
    store_passwd: SSL_STORE_PASSWORD,
    total_amount: String(transactionDoc.amount),
    currency: 'BDT',
    tran_id: transactionId,
    success_url: successUrl,
    fail_url: failUrl,
    cancel_url: cancelUrl,
    ipn_url: ipnUrl,
    cus_name: booking.customerName || 'CaterPro Customer',
    cus_email: booking.customerEmail || 'customer@caterpro.local',
    cus_add1: booking.eventLocation || 'Dhaka',
    cus_city: 'Dhaka',
    cus_country: 'Bangladesh',
    cus_phone: booking.customerPhone || '01700000000',
    shipping_method: 'NO',
    product_name: `Catering Package: ${booking.packageSnapshot?.packageName || 'CaterPro'}`.slice(0, 250),
    product_category: 'Catering Service',
    product_profile: 'general',
    num_of_item: '1',
    value_a: safeId(bookingId),
    value_b: transactionId,
  });

  let gatewayResponse = null;
  try {
    const response = await fetch(`${SSL_BASE_URL}/gwprocess/v4/api.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: AbortSignal.timeout(20000),
    });
    const responseText = await response.text();
    try {
      gatewayResponse = JSON.parse(responseText);
    } catch {
      console.error('[payment] SSLCommerz init returned a non-JSON response (HTTP ' + response.status + ').');
      throw new Error('Invalid gateway response');
    }
    if (!response.ok) throw new Error(`Gateway HTTP ${response.status}`);
  } catch (error) {
    console.error('[payment] SSLCommerz session init failed:', error.message);
    await failActivePayment(insertedTransaction, 'Failed', 'Could not initialize payment session with SSLCommerz');
    throw new ApiError(502, 'Could not start the payment session. Please try again in a moment.');
  }

  const paymentUrl = typeof gatewayResponse?.GatewayPageURL === 'string' ? gatewayResponse.GatewayPageURL : '';
  // Official SSLCommerz endpoints always return HTTPS. Plain HTTP is accepted
  // only when SSLCOMMERZ_BASE_URL itself points at an explicit HTTP test/mock gateway.
  const paymentUrlIsSecure =
    /^https:\/\//i.test(paymentUrl) || (SSL_BASE_URL.startsWith('http://') && /^http:\/\//i.test(paymentUrl));
  if (gatewayResponse?.status !== 'SUCCESS' || !paymentUrlIsSecure) {
    console.error('[payment] SSLCommerz rejected the session:', String(gatewayResponse?.failedreason || 'unknown reason').slice(0, 200));
    await failActivePayment(insertedTransaction, 'Failed', 'SSLCommerz rejected the payment session');
    throw new ApiError(502, 'The payment gateway could not start your payment session. Please try again.');
  }

  await transactionsCol.updateOne(
    { _id: insertedTransaction._id, status: 'Pending' },
    {
      $set: {
        gatewaySessionKey: String(gatewayResponse.sessionkey || ''),
        gatewayRedirectUrl: paymentUrl,
        updatedAt: new Date(),
      },
    },
  );

  return ok(
    res,
    {
      transactionId,
      bookingId: safeId(bookingId),
      amount: transactionDoc.amount,
      currency: 'BDT',
      paymentUrl,
      reused: false,
    },
    201,
  );
});

// Authenticated customer payment status lookup for the payment result page.
// It never trusts browser-supplied gateway parameters: status is read from the
// server-side records that only verified callbacks/IPN can update.
app.post('/api/payments/verify', requireAuth, requireRole(ROLES.CUSTOMER), async (req, res) => {
  const body = parse(paymentVerifySchema, req.body);

  let transaction = null;
  if (body.transactionId) {
    transaction = await transactionsCol.findOne({ transactionId: body.transactionId, customerId: req.user.id });
  }
  if (!transaction && body.bookingId) {
    transaction = await transactionsCol.findOne(
      { bookingId: new ObjectId(body.bookingId), customerId: req.user.id },
      { sort: { createdAt: -1 } },
    );
  }

  const bookingId = transaction ? transaction.bookingId : body.bookingId ? new ObjectId(body.bookingId) : null;
  if (!bookingId) throw new ApiError(404, 'Payment or booking not found.');
  const booking = await bookingsCol.findOne({ _id: bookingId, customerId: req.user.id });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  const [relatedDocs, review] = await Promise.all([
    transaction
      ? [transaction]
      : transactionsCol.find({ bookingId: booking._id }).sort({ createdAt: -1 }).toArray(),
    reviewsCol.findOne({ bookingId: booking._id }),
  ]);
  const latest = transaction || relatedDocs[0] || null;
  const statusMap = { Paid: 'paid', Pending: 'pending', Failed: 'failed', Cancelled: 'cancelled', Refunded: 'refunded' };
  const status =
    booking.paymentStatus === 'Paid'
      ? 'paid'
      : latest
        ? statusMap[latest.status] || String(latest.status || 'pending').toLowerCase()
        : String(booking.paymentStatus || 'unpaid').toLowerCase();

  const messages = {
    paid: 'Your payment has been verified by the gateway and recorded on this booking.',
    pending: 'The payment is still being confirmed by the gateway. Please check again in a moment.',
    failed: 'The payment attempt failed and no money was taken. You can safely try paying again.',
    cancelled: 'The payment was cancelled before completion. No money was taken.',
    refunded: 'This payment has been recorded as refunded.',
  };

  return ok(res, {
    status,
    transaction: latest ? serializeTransaction(latest) : null,
    message: messages[status] || 'Payment status is not finalised yet.',
    booking: serializeBooking(booking, {
      canCancel: booking.status === 'Pending',
      canPay: booking.status === 'Completed' && !['Paid', 'Refunded'].includes(booking.paymentStatus),
      canReview: booking.status === 'Completed' && booking.paymentStatus === 'Paid' && !review,
      hasReview: Boolean(review),
      transactions: relatedDocs.map(serializeTransaction),
    }),
  });
});

async function handleGatewayBrowserCallback(kind, req, res) {
  const data = req.body && typeof req.body === 'object' ? req.body : {};
  const tranId = typeof data.tran_id === 'string' ? data.tran_id.trim() : '';
  const failureBase = kind === 'cancel' ? PAYMENT_CANCEL_REDIRECT : PAYMENT_FAIL_REDIRECT;

  if (!tranId) {
    return res.redirect(302, appendQueryParams(PAYMENT_FAIL_REDIRECT, { status: 'invalid_callback' }));
  }

  const transaction = await transactionsCol.findOne({ transactionId: tranId });
  if (!transaction) {
    return res.redirect(302, appendQueryParams(PAYMENT_FAIL_REDIRECT, { status: 'invalid_transaction', transactionId: tranId }));
  }

  const baseParams = { bookingId: safeId(transaction.bookingId), transactionId: tranId };

  if (transaction.status === 'Paid') {
    return res.redirect(302, appendQueryParams(PAYMENT_SUCCESS_REDIRECT, { ...baseParams, status: 'paid' }));
  }

  if (kind === 'success') {
    const valId = typeof data.val_id === 'string' ? data.val_id.trim() : '';
    if (!valId) {
      // No mutation: an unauthenticated POST without a validation id must never
      // be able to kill a payment. The IPN still validates it server-to-server.
      return res.redirect(302, appendQueryParams(PAYMENT_FAIL_REDIRECT, { ...baseParams, status: 'verification_pending' }));
    }
    try {
      const result = await finalizePayment(tranId, valId);
      if (result.status === 'paid') {
        return res.redirect(302, appendQueryParams(PAYMENT_SUCCESS_REDIRECT, { ...baseParams, status: 'paid' }));
      }
      return res.redirect(302, appendQueryParams(PAYMENT_FAIL_REDIRECT, { ...baseParams, status: result.status || 'failed' }));
    } catch (error) {
      // Network/verification outage: keep the transaction Pending so IPN can validate it later.
      console.error('[payment] Success callback verification error:', error.message);
      return res.redirect(302, appendQueryParams(PAYMENT_FAIL_REDIRECT, { ...baseParams, status: 'verification_pending' }));
    }
  }

  if (kind === 'cancel') {
    await failActivePayment(transaction, 'Cancelled', 'Payment cancelled by customer at gateway');
    return res.redirect(302, appendQueryParams(PAYMENT_CANCEL_REDIRECT, { ...baseParams, status: 'cancelled' }));
  }

  await failActivePayment(transaction, 'Failed', 'Payment failed at gateway');
  return res.redirect(302, appendQueryParams(failureBase, { ...baseParams, status: 'failed' }));
}

app.post('/api/payments/callback/success', gatewayCallbackLimiter, async (req, res) => {
  await handleGatewayBrowserCallback('success', req, res);
});

app.post('/api/payments/callback/fail', gatewayCallbackLimiter, async (req, res) => {
  await handleGatewayBrowserCallback('fail', req, res);
});

app.post('/api/payments/callback/cancel', gatewayCallbackLimiter, async (req, res) => {
  await handleGatewayBrowserCallback('cancel', req, res);
});

app.post('/api/payments/ipn', gatewayCallbackLimiter, async (req, res) => {
  if (!PAYMENT_CONFIGURED) {
    return res.status(503).json({ success: false, message: buildVerificationMissingMessage() });
  }
  const data = req.body && typeof req.body === 'object' ? req.body : {};
  const tranId = typeof data.tran_id === 'string' ? data.tran_id.trim() : '';
  const valId = typeof data.val_id === 'string' ? data.val_id.trim() : '';
  if (!tranId || !valId) {
    return res.status(400).json({ success: false, message: 'Invalid IPN payload.' });
  }

  try {
    const transaction = await transactionsCol.findOne({ transactionId: tranId });
    if (!transaction) return res.status(404).json({ success: false, message: 'Transaction not found.' });
    const result = await finalizePayment(tranId, valId);
    return res.status(200).json({ success: true, data: { status: result.status, transactionId: tranId } });
  } catch (error) {
    console.error('[payment] IPN processing error:', error.message);
    return res.status(502).json({ success: false, message: 'IPN processing failed. Please retry.' });
  }
});

/* ============================================================================
 * 18. CATERING MANAGER DASHBOARD APIs
 * ========================================================================== */

async function getExistingCategoryOrThrow(categoryId) {
  const category = await categories.findOne({ _id: new ObjectId(categoryId) });
  if (!category) throw new ApiError(400, 'Selected category does not exist.');
  return category;
}

async function getOwnManagerPackageOrThrow(packageObjectId, managerId) {
  const doc = await packagesCol.findOne({
    _id: packageObjectId,
    managerId,
    isDeleted: { $ne: true },
  });
  if (!doc) throw new ApiError(404, 'Catering package not found.');
  return doc;
}

async function getOwnManagerBookingOrThrow(bookingObjectId, managerId) {
  const doc = await bookingsCol.findOne({ _id: bookingObjectId, managerId });
  if (!doc) throw new ApiError(404, 'Booking not found.');
  return doc;
}

app.get('/api/manager/profile', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  return ok(res, {
    user: req.user,
    business: serializeManagerProfile(req.managerProfile),
  });
});

app.patch('/api/manager/profile', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const body = parse(managerProfileUpdateSchema, req.body);
  const now = new Date();
  const businessUpdate = {};
  const personalUpdate = {};

  for (const key of ['businessName', 'description', 'contactNumber', 'address', 'businessImage']) {
    if (body[key] !== undefined) businessUpdate[key] = body[key];
  }
  for (const key of ['name', 'image', 'phone']) {
    if (body[key] !== undefined) personalUpdate[key] = body[key];
  }
  if (!Object.keys(businessUpdate).length && !Object.keys(personalUpdate).length) {
    throw new ApiError(400, 'No profile fields were provided to update.');
  }

  if (Object.keys(businessUpdate).length) {
    businessUpdate.updatedAt = now;
    await managers.updateOne({ userId: req.user.id }, { $set: businessUpdate });
  }
  if (Object.keys(personalUpdate).length) {
    personalUpdate.updatedAt = now;
    await users.updateOne({ _id: req.user.id }, { $set: personalUpdate });
  }

  const [userDoc, profile] = await Promise.all([
    users.findOne({ _id: req.user.id }),
    managers.findOne({ userId: req.user.id }),
  ]);
  return ok(res, { user: serializeUser(userDoc), business: serializeManagerProfile(profile) });
});

app.get('/api/manager/overview', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const managerId = req.user.id;
  const monthKeys = lastNMonthKeys(12);
  const monthStart = startOfMonthsAgo(12);

  const [
    totalPackages,
    [bookingFacets],
    [transactionFacets],
    recentBookings,
    awaitingPaymentEvents,
    monthlyRevenueRows,
    monthlyBookingRows,
    popularPackages,
    [ratingStats],
  ] = await Promise.all([
    packagesCol.countDocuments({ managerId, isDeleted: { $ne: true } }),
    bookingsCol
      .aggregate([
        { $match: { managerId } },
        {
          $facet: {
            totals: [
              {
                $group: {
                  _id: null,
                  totalBookings: { $sum: 1 },
                  pendingRequests: { $sum: { $cond: [{ $eq: ['$status', 'Pending'] }, 1, 0] } },
                  confirmedBookings: { $sum: { $cond: [{ $in: ['$status', CONFIRMED_LIKE_STATUSES] }, 1, 0] } },
                  activeEvents: {
                    $sum: {
                      $cond: [{ $in: ['$status', ['Confirmed', 'Preparation', 'In Progress']] }, 1, 0],
                    },
                  },
                  completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
                  awaitingPaymentCount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        1,
                        0,
                      ],
                    },
                  },
                  awaitingPaymentAmount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        '$totalAmount',
                        0,
                      ],
                    },
                  },
                },
              },
            ],
            byStatus: [{ $group: { _id: '$status', count: { $sum: 1 } } }],
            byPaymentStatus: [
              { $group: { _id: '$paymentStatus', count: { $sum: 1 }, amount: { $sum: '$totalAmount' } } },
            ],
          },
        },
      ])
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { managerId } },
        {
          $facet: {
            totals: [
              { $match: { status: 'Paid' } },
              { $group: { _id: null, totalRevenueReceived: { $sum: '$amount' }, successfulTransactions: { $sum: 1 } } },
            ],
            byStatus: [{ $group: { _id: '$status', count: { $sum: 1 }, amount: { $sum: '$amount' } } }],
          },
        },
      ])
      .toArray(),
    bookingsCol.find({ managerId }).sort({ createdAt: -1 }).limit(5).toArray(),
    bookingsCol
      .find({ managerId, status: 'Completed', paymentStatus: { $in: AWAITING_PAYMENT_STATUSES } })
      .sort({ eventDate: 1 })
      .limit(5)
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { managerId, status: 'Paid', paidAt: { $gte: monthStart } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m', date: '$paidAt', timezone: 'UTC' } },
            revenue: { $sum: '$amount' },
            transactions: { $sum: 1 },
          },
        },
      ])
      .toArray(),
    bookingsCol
      .aggregate([
        { $match: { managerId, createdAt: { $gte: monthStart } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m', date: '$createdAt', timezone: 'UTC' } },
            bookings: { $sum: 1 },
            completed: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
          },
        },
      ])
      .toArray(),
    bookingsCol
      .aggregate([
        { $match: { managerId } },
        {
          $group: {
            _id: '$packageId',
            packageName: { $first: '$packageSnapshot.packageName' },
            bookings: { $sum: 1 },
            completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            paidRevenue: {
              $sum: { $cond: [{ $eq: ['$paymentStatus', 'Paid'] }, '$totalAmount', 0] },
            },
          },
        },
        { $sort: { bookings: -1, paidRevenue: -1 } },
        { $limit: 5 },
      ])
      .toArray(),
    reviewsCol
      .aggregate([
        { $match: { managerId } },
        { $group: { _id: null, averageRating: { $avg: '$rating' }, reviewCount: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const totals = bookingFacets?.totals?.[0] || {
    totalBookings: 0,
    pendingRequests: 0,
    confirmedBookings: 0,
    activeEvents: 0,
    completedEvents: 0,
    awaitingPaymentCount: 0,
    awaitingPaymentAmount: 0,
  };
  const revenueTotals = transactionFacets?.totals?.[0] || {
    totalRevenueReceived: 0,
    successfulTransactions: 0,
  };

  const paymentByStatus = Object.fromEntries(TRANSACTION_STATUSES.map((status) => [status, { count: 0, amount: 0 }]));
  for (const row of transactionFacets?.byStatus || []) {
    if (paymentByStatus[row._id]) paymentByStatus[row._id] = { count: row.count, amount: roundMoney(row.amount) };
  }
  const bookingPaymentByStatus = Object.fromEntries(PAYMENT_STATUSES.map((status) => [status, { count: 0, amount: 0 }]));
  for (const row of bookingFacets?.byPaymentStatus || []) {
    if (bookingPaymentByStatus[row._id]) {
      bookingPaymentByStatus[row._id] = { count: row.count, amount: roundMoney(row.amount) };
    }
  }

  return ok(res, {
    stats: {
      totalPackages,
      totalBookingRequests: totals.totalBookings,
      pendingRequests: totals.pendingRequests,
      confirmedBookings: totals.confirmedBookings,
      activeEvents: totals.activeEvents,
      completedEvents: totals.completedEvents,
      completedEventsAwaitingPayment: totals.awaitingPaymentCount,
      awaitingPaymentAmount: roundMoney(totals.awaitingPaymentAmount),
      totalRevenueReceived: roundMoney(revenueTotals.totalRevenueReceived),
      successfulTransactions: revenueTotals.successfulTransactions,
      averageRating: roundRating(ratingStats?.averageRating || 0),
      reviewCount: ratingStats?.reviewCount || 0,
    },
    paymentOverview: {
      totalRevenueReceived: roundMoney(revenueTotals.totalRevenueReceived),
      successfulTransactions: revenueTotals.successfulTransactions,
      pendingPaymentsAmount: roundMoney(totals.awaitingPaymentAmount),
      pendingPaymentsCount: totals.awaitingPaymentCount,
      transactionsByStatus: Object.fromEntries(
        TRANSACTION_STATUSES.map((status) => [
          status,
          { count: paymentByStatus[status].count, amount: paymentByStatus[status].amount },
        ]),
      ),
      bookingPaymentStatus: PAYMENT_STATUSES.map((status) => ({
        paymentStatus: status,
        count: bookingPaymentByStatus[status].count,
        amount: bookingPaymentByStatus[status].amount,
      })),
    },
    bookingStatusDistribution: (bookingFacets?.byStatus || []).map((row) => ({ status: row._id, count: row.count })),
    monthlyRevenue: fillMonthlySeries(monthKeys, monthlyRevenueRows, (month, row) => ({
      month,
      revenue: roundMoney(row.revenue || 0),
      transactions: row.transactions || 0,
    })),
    monthlyBookings: fillMonthlySeries(monthKeys, monthlyBookingRows, (month, row) => ({
      month,
      bookings: row.bookings || 0,
      completed: row.completed || 0,
    })),
    popularPackages: popularPackages.map((row) => ({
      packageId: safeId(row._id),
      packageName: row.packageName || 'Catering Package',
      bookings: row.bookings,
      completedEvents: row.completedEvents,
      paidRevenue: roundMoney(row.paidRevenue || 0),
    })),
    recentBookings: recentBookings.map((booking) => serializeBooking(booking)),
    awaitingPaymentEvents: awaitingPaymentEvents.map((booking) => serializeBooking(booking)),
  });
});

/* ---------------------------- Manager: Packages --------------------------- */

app.get('/api/manager/packages', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const q = parse(managerPackageQuerySchema, req.query);
  const filter = { managerId: req.user.id, isDeleted: { $ne: true } };

  if (q.search) filter.name = { $regex: escapeRegex(q.search), $options: 'i' };
  if (q.category) {
    const categoryFilter = await resolveCategoryFilter(q.category);
    if (!categoryFilter) return ok(res, [], 200, { pagination: paginationMeta(0, q.page, q.limit) });
    filter.categoryId = categoryFilter;
  }
  if (q.isPublished !== undefined) filter.isPublished = q.isPublished === 'true';

  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    packagesCol.find(filter).sort(sortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    packagesCol.countDocuments(filter),
  ]);
  const data = await decoratePackageDocs(docs, { managerMode: 'none' });
  return ok(res, data, 200, { pagination: paginationMeta(total, q.page, q.limit) });
});

app.post('/api/manager/packages', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const body = parse(packageCreateSchema, req.body);
  const category = await getExistingCategoryOrThrow(body.categoryId);
  const now = new Date();
  const images = [...new Set([body.image, ...(body.images || [])].filter(Boolean))].slice(0, 6);

  const doc = {
    managerId: req.user.id,
    name: body.name,
    description: body.description,
    categoryId: category._id,
    image: body.image,
    images,
    pricePerPerson: roundMoney(body.pricePerPerson),
    minGuests: body.minGuests,
    menuItems: body.menuItems.map((item) => ({
      _id: new ObjectId(),
      name: item.name,
      description: item.description,
      category: item.category,
      image: item.image || '',
    })),
    additionalInfo: body.additionalInfo || '',
    isPublished: body.isPublished,
    // isFeatured is admin-only: a manager must not be able to place their own
    // package on the homepage featured grid or at the top of AI recommendations.
    isFeatured: false,
    isDeleted: false,
    deletedAt: null,
    createdAt: now,
    updatedAt: now,
  };

  const result = await packagesCol.insertOne(doc);
  const data = await getOneDecoratedPackage({ ...doc, _id: result.insertedId }, { managerMode: 'none' });
  return ok(res, data, 201);
});

app.get('/api/manager/packages/:id', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const doc = await getOwnManagerPackageOrThrow(new ObjectId(id), req.user.id);
  return ok(res, await getOneDecoratedPackage(doc, { managerMode: 'none' }));
});

app.patch('/api/manager/packages/:id', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(packageUpdateSchema, req.body);
  if (!Object.keys(body).length) throw new ApiError(400, 'No package fields were provided to update.');

  const existing = await getOwnManagerPackageOrThrow(new ObjectId(id), req.user.id);
  const update = { updatedAt: new Date() };

  if (body.name !== undefined) update.name = body.name;
  if (body.description !== undefined) update.description = body.description;
  if (body.additionalInfo !== undefined) update.additionalInfo = body.additionalInfo;
  if (body.pricePerPerson !== undefined) update.pricePerPerson = roundMoney(body.pricePerPerson);
  if (body.minGuests !== undefined) update.minGuests = body.minGuests;
  if (body.isPublished !== undefined) update.isPublished = body.isPublished;
  // body.isFeatured is intentionally ignored: only the admin can feature a package.

  if (body.categoryId !== undefined) {
    const category = await getExistingCategoryOrThrow(body.categoryId);
    update.categoryId = category._id;
  }

  if (body.image !== undefined || body.images !== undefined) {
    const existingImages = Array.isArray(existing.images) && existing.images.length
      ? existing.images
      : [existing.image].filter(Boolean);
    let primaryImage = body.image !== undefined ? body.image : existing.image;
    if (body.image === undefined && body.images !== undefined) {
      if (body.images.length && !body.images.includes(primaryImage)) primaryImage = body.images[0];
    }
    const gallerySource = body.images !== undefined ? body.images : existingImages;
    update.image = primaryImage;
    update.images = [...new Set([primaryImage, ...gallerySource].filter(Boolean))].slice(0, 6);
  }

  if (body.menuItems !== undefined) {
    update.menuItems = body.menuItems.map((item) => ({
      _id: new ObjectId(),
      name: item.name,
      description: item.description,
      category: item.category,
      image: item.image || '',
    }));
  }

  const updated = await packagesCol.findOneAndUpdate(
    { _id: existing._id, managerId: req.user.id, isDeleted: { $ne: true } },
    { $set: update },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Catering package not found.');
  return ok(res, await getOneDecoratedPackage(updated, { managerMode: 'none' }));
});

app.delete('/api/manager/packages/:id', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const now = new Date();
  // Soft delete: existing bookings keep their packageSnapshot and no history is lost.
  const updated = await packagesCol.findOneAndUpdate(
    { _id: new ObjectId(id), managerId: req.user.id, isDeleted: { $ne: true } },
    { $set: { isDeleted: true, isPublished: false, deletedAt: now, updatedAt: now } },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Catering package not found.');
  return ok(res, {
    id: safeId(updated._id),
    deleted: true,
    message: 'Package removed from the catalogue. Existing bookings retain their saved package and menu details.',
  });
});

app.post('/api/manager/packages/:id/items', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const item = parse(menuItemSchema, req.body);
  const existing = await getOwnManagerPackageOrThrow(new ObjectId(id), req.user.id);
  if ((existing.menuItems || []).length >= 50) throw new ApiError(400, 'A package can contain at most 50 menu items.');

  const newItem = {
    _id: new ObjectId(),
    name: item.name,
    description: item.description,
    category: item.category,
    image: item.image || '',
  };
  const updated = await packagesCol.findOneAndUpdate(
    { _id: existing._id, managerId: req.user.id, isDeleted: { $ne: true } },
    { $push: { menuItems: newItem }, $set: { updatedAt: new Date() } },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Catering package not found.');
  const [decorated, menuItem] = await Promise.all([
    getOneDecoratedPackage(updated, { managerMode: 'none' }),
    Promise.resolve(serializeMenuItem(newItem)),
  ]);
  return ok(res, { package: decorated, menuItem }, 201);
});

app.patch('/api/manager/packages/:id/items/:itemId', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id, itemId } = parse(z.object({ id: objectIdString, itemId: objectIdString }), req.params);
  const body = parse(menuItemSchema.partial(), req.body);
  const existing = await getOwnManagerPackageOrThrow(new ObjectId(id), req.user.id);
  const itemObjectId = new ObjectId(itemId);
  const existingItem = (existing.menuItems || []).find((item) => safeId(item._id) === itemId);
  if (!existingItem) throw new ApiError(404, 'Menu item not found in this package.');

  const update = { updatedAt: new Date() };
  for (const key of ['name', 'description', 'category', 'image']) {
    if (body[key] !== undefined) update[`menuItems.$.${key}`] = body[key] || (key === 'image' ? '' : body[key]);
  }
  if (Object.keys(update).length === 1) throw new ApiError(400, 'No menu item fields were provided to update.');

  const updated = await packagesCol.findOneAndUpdate(
    { _id: existing._id, managerId: req.user.id, isDeleted: { $ne: true }, 'menuItems._id': itemObjectId },
    { $set: update },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Menu item not found in this package.');
  return ok(res, await getOneDecoratedPackage(updated, { managerMode: 'none' }));
});

app.delete('/api/manager/packages/:id/items/:itemId', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id, itemId } = parse(z.object({ id: objectIdString, itemId: objectIdString }), req.params);
  const existing = await getOwnManagerPackageOrThrow(new ObjectId(id), req.user.id);
  const itemObjectId = new ObjectId(itemId);
  const itemExists = (existing.menuItems || []).some((item) => safeId(item._id) === itemId);
  if (!itemExists) throw new ApiError(404, 'Menu item not found in this package.');
  if ((existing.menuItems || []).length <= 1) {
    throw new ApiError(400, 'A package must contain at least one menu item.');
  }

  const updated = await packagesCol.findOneAndUpdate(
    { _id: existing._id, managerId: req.user.id, isDeleted: { $ne: true } },
    { $pull: { menuItems: { _id: itemObjectId } }, $set: { updatedAt: new Date() } },
    { returnDocument: 'after' },
  );
  return ok(res, await getOneDecoratedPackage(updated, { managerMode: 'none' }));
});

/* ------------------------ Manager: Booking Requests ----------------------- */

app.get('/api/manager/bookings', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const q = parse(managerBookingListQuerySchema, req.query);
  const filter = bookingFilterFromQuery(q, { managerId: req.user.id });
  const skip = (q.page - 1) * q.limit;

  const [docs, total, statusRows] = await Promise.all([
    bookingsCol.find(filter).sort(bookingSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    bookingsCol.countDocuments(filter),
    bookingsCol
      .aggregate([{ $match: { managerId: req.user.id } }, { $group: { _id: '$status', count: { $sum: 1 } } }])
      .toArray(),
  ]);

  const statusCounts = Object.fromEntries(BOOKING_STATUSES.map((status) => [status, 0]));
  for (const row of statusRows) if (row._id in statusCounts) statusCounts[row._id] = row.count;

  return ok(res, docs.map((booking) => serializeBooking(booking)), 200, {
    pagination: paginationMeta(total, q.page, q.limit),
    statusCounts,
  });
});

app.get('/api/manager/bookings/:id', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const booking = await getOwnManagerBookingOrThrow(new ObjectId(id), req.user.id);
  const transactions = await transactionsCol.find({ bookingId: booking._id }).sort({ createdAt: -1 }).toArray();
  const review = await reviewsCol.findOne({ bookingId: booking._id });
  return ok(
    res,
    serializeBooking(booking, {
      transactions: transactions.map(serializeTransaction),
      review: review ? serializeReview(review) : null,
    }),
  );
});

app.patch('/api/manager/bookings/:id/accept', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const bookingId = new ObjectId(id);
  const booking = await getOwnManagerBookingOrThrow(bookingId, req.user.id);
  if (booking.status !== 'Pending') {
    throw new ApiError(409, `Only pending booking requests can be accepted. This booking is ${booking.status}.`);
  }

  const now = new Date();
  const updated = await bookingsCol.findOneAndUpdate(
    { _id: bookingId, managerId: req.user.id, status: 'Pending' },
    {
      $set: { status: 'Confirmed', acceptedAt: now, updatedAt: now },
      $push: {
        statusHistory: {
          status: 'Confirmed',
          changedBy: 'manager',
          changedById: req.user.id,
          changedAt: now,
          note: 'Booking request accepted by catering manager',
        },
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(409, 'This booking request has already been processed.');

  const dateText = new Date(updated.eventDate).toLocaleDateString('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
  await notify({
    userId: updated.customerId,
    type: 'booking_accepted',
    title: 'Booking request accepted',
    message: `${updated.managerBusinessName || 'Your catering manager'} accepted booking ${updated.bookingCode} for ${dateText}. No payment is required yet.`,
    link: `/dashboard/customer/bookings/${bookingId}`,
  });
  queueEmail({
    to: updated.customerEmail,
    subject: `Booking ${updated.bookingCode} accepted — CaterPro`,
    text: `Good news! ${updated.managerBusinessName || 'Your catering manager'} accepted your booking request for ${updated.packageSnapshot?.packageName || 'your catering package'} on ${dateText}. No payment is required at this stage.`,
    html: emailLayout(
      'Your booking request was accepted',
      [
        `Hello ${updated.customerName || 'there'},`,
        `${updated.managerBusinessName || 'Your catering manager'} accepted your booking request for "${updated.packageSnapshot?.packageName || 'your catering package'}".`,
        `Event date: ${dateText}`,
        `Booking code: ${updated.bookingCode}`,
        'Your booking is now Confirmed. No payment is required at this stage — you will pay the full amount only after the event is completed.',
      ],
      `/dashboard/customer/bookings/${bookingId}`,
    ),
  });

  return ok(res, serializeBooking(updated, { allowedNextStatuses: nextStatusesFor(updated) }));
});

app.patch('/api/manager/bookings/:id/reject', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(rejectBookingSchema, req.body);
  const bookingId = new ObjectId(id);
  const booking = await getOwnManagerBookingOrThrow(bookingId, req.user.id);
  if (booking.status !== 'Pending') {
    throw new ApiError(409, `Only pending booking requests can be rejected. This booking is ${booking.status}.`);
  }

  const now = new Date();
  const reason = body.reason || 'The catering manager is unavailable for this event date.';
  const updated = await bookingsCol.findOneAndUpdate(
    { _id: bookingId, managerId: req.user.id, status: 'Pending' },
    {
      $set: {
        status: 'Rejected',
        rejectionReason: reason,
        rejectedAt: now,
        updatedAt: now,
      },
      $push: {
        statusHistory: {
          status: 'Rejected',
          changedBy: 'manager',
          changedById: req.user.id,
          changedAt: now,
          note: reason,
        },
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(409, 'This booking request has already been processed.');

  await notify({
    userId: updated.customerId,
    type: 'booking_rejected',
    title: 'Booking request declined',
    message: `Booking ${updated.bookingCode} was declined. Reason: ${reason}`,
    link: `/dashboard/customer/bookings/${bookingId}`,
  });
  queueEmail({
    to: updated.customerEmail,
    subject: `Update on booking ${updated.bookingCode} — CaterPro`,
    text: `Unfortunately ${updated.managerBusinessName || 'the catering manager'} could not accept booking ${updated.bookingCode}. Reason: ${reason}`,
    html: emailLayout(
      'Booking request declined',
      [
        `Hello ${updated.customerName || 'there'},`,
        `${updated.managerBusinessName || 'The catering manager'} could not accept your booking request ${updated.bookingCode}.`,
        `Reason: ${reason}`,
        'You can explore other catering packages and submit a new request at any time.',
      ],
      `/dashboard/customer/bookings/${bookingId}`,
    ),
  });

  return ok(res, serializeBooking(updated));
});

app.patch('/api/manager/bookings/:id/status', formLimiter, requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(progressBookingSchema, req.body);
  const bookingId = new ObjectId(id);
  const booking = await getOwnManagerBookingOrThrow(bookingId, req.user.id);

  if (booking.status === body.status) {
    throw new ApiError(400, `This booking is already marked as ${body.status}.`);
  }
  const expectedNext = NEXT_EVENT_STATUS[booking.status];
  if (!expectedNext) {
    throw new ApiError(
      409,
      `Event progress cannot be updated from "${booking.status}". Only Confirmed bookings move through Preparation, In Progress and Completed.`,
    );
  }
  if (body.status !== expectedNext) {
    throw new ApiError(409, `Invalid status transition: ${booking.status} → ${body.status}. The next allowed status is ${expectedNext}.`);
  }

  const now = new Date();
  const update = {
    $set: { status: body.status, updatedAt: now },
    $push: {
      statusHistory: {
        status: body.status,
        changedBy: 'manager',
        changedById: req.user.id,
        changedAt: now,
        note:
          body.status === 'Completed'
            ? 'Catering service completed. Customer can now pay the full amount.'
            : `Event moved to ${body.status}`,
      },
    },
  };
  if (body.status === 'Completed') {
    update.$set.completedAt = now;
    // paymentStatus is deliberately NOT modified here. Only verified payment callbacks may set Paid.
  }

  const updated = await bookingsCol.findOneAndUpdate(
    { _id: bookingId, managerId: req.user.id, status: booking.status },
    update,
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(409, 'The booking status changed while updating. Please refresh and try again.');

  if (body.status === 'Completed') {
    const amountText = Number(updated.totalAmount).toLocaleString('en-US');
    await notify({
      userId: updated.customerId,
      type: 'service_completed',
      title: 'Catering service completed — payment now available',
      message: `Booking ${updated.bookingCode} is complete. You can now pay BDT ${amountText} securely through CaterPro.`,
      link: `/dashboard/customer/bookings/${bookingId}`,
    });
    queueEmail({
      to: updated.customerEmail,
      subject: `Your catering service is complete — pay for booking ${updated.bookingCode}`,
      text: `The catering service for booking ${updated.bookingCode} has been marked Completed. You can now pay the full amount of BDT ${amountText} securely from your CaterPro dashboard.`,
      html: emailLayout(
        'Catering service completed',
        [
          `Hello ${updated.customerName || 'there'},`,
          `${updated.managerBusinessName || 'Your catering manager'} has marked booking ${updated.bookingCode} as Completed.`,
          `Amount due: BDT ${amountText} (full payment).`,
          'Payment is now available in your dashboard. CaterPro never asks for advance or partial payments.',
        ],
        `/dashboard/customer/bookings/${bookingId}`,
      ),
    });
  }

  return ok(res, serializeBooking(updated));
});

/* ------------------------- Manager: Confirmed Events ---------------------- */

app.get('/api/manager/events', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const q = parse(eventsQuerySchema, req.query);
  const filter = { managerId: req.user.id, status: { $in: ACCEPTED_EVENT_STATUSES } };

  if (q.phase === 'upcoming') filter.status = { $in: ['Confirmed', 'Preparation'] };
  else if (q.phase === 'ongoing') filter.status = 'In Progress';
  else if (q.phase === 'completed') filter.status = 'Completed';

  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: 'i' };
    filter.$or = [
      { customerName: rx },
      { bookingCode: rx },
      { eventLocation: rx },
      { eventType: rx },
      { 'packageSnapshot.packageName': rx },
    ];
  }

  let sort;
  if (q.sort) sort = bookingSortToMongo(q.sort);
  else if (q.phase === 'completed') sort = { eventDate: -1, createdAt: -1 };
  else if (q.phase === 'upcoming' || q.phase === 'ongoing') sort = { eventDate: 1, createdAt: 1 };
  else sort = { createdAt: -1 };

  const skip = (q.page - 1) * q.limit;
  const [docs, total, statusRows] = await Promise.all([
    bookingsCol.find(filter).sort(sort).skip(skip).limit(q.limit).toArray(),
    bookingsCol.countDocuments(filter),
    bookingsCol
      .aggregate([
        { $match: { managerId: req.user.id, status: { $in: ACCEPTED_EVENT_STATUSES } } },
        { $group: { _id: '$status', count: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const byStatus = Object.fromEntries(ACCEPTED_EVENT_STATUSES.map((status) => [status, 0]));
  for (const row of statusRows) if (row._id in byStatus) byStatus[row._id] = row.count;
  const counts = {
    upcoming: byStatus.Confirmed + byStatus.Preparation,
    ongoing: byStatus['In Progress'],
    completed: byStatus.Completed,
    all: ACCEPTED_EVENT_STATUSES.reduce((sum, status) => sum + byStatus[status], 0),
  };

  return ok(res, docs.map((booking) => serializeBooking(booking)), 200, {
    pagination: paginationMeta(total, q.page, q.limit),
    counts,
    byStatus,
  });
});

app.get('/api/manager/calendar', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const q = parse(calendarQuerySchema, req.query);
  const now = new Date();
  let from = q.from ? new Date(q.from) : new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
  let to = q.to ? new Date(q.to) : new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 2, 0, 23, 59, 59, 999));
  if (q.from && /^\d{4}-\d{2}-\d{2}$/.test(String(q.from).trim())) from = new Date(`${String(q.from).trim()}T00:00:00.000Z`);
  if (q.to && /^\d{4}-\d{2}-\d{2}$/.test(String(q.to).trim())) to = new Date(`${String(q.to).trim()}T23:59:59.999Z`);
  if (from.getTime() > to.getTime()) throw new ApiError(400, 'Start date cannot be after end date.');
  if (to.getTime() - from.getTime() > 370 * 24 * 60 * 60 * 1000) {
    throw new ApiError(400, 'Calendar range cannot exceed 370 days.');
  }

  const docs = await bookingsCol
    .find({
      managerId: req.user.id,
      status: { $in: ACCEPTED_EVENT_STATUSES },
      eventDate: { $gte: from, $lte: to },
    })
    .sort({ eventDate: 1 })
    .toArray();

  const events = docs.map((booking) => ({
    id: safeId(booking._id),
    bookingCode: booking.bookingCode,
    title: `${booking.packageSnapshot?.packageName || 'Catering'} — ${booking.customerName}`,
    eventDate: booking.eventDate,
    status: booking.status,
    paymentStatus: booking.paymentStatus,
    eventType: booking.eventType,
    eventLocation: booking.eventLocation,
    guestCount: booking.guestCount,
    customerName: booking.customerName,
    packageName: booking.packageSnapshot?.packageName || '',
    totalAmount: booking.totalAmount,
  }));

  return ok(res, events, 200, {
    from: from.toISOString(),
    to: to.toISOString(),
    total: events.length,
  });
});

/* ------------------------ Manager: Payments & Revenue --------------------- */

app.get('/api/manager/payments', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const q = parse(paymentListQuerySchema, req.query);
  const baseMatch = { managerId: req.user.id };
  const filter = transactionFilterFromQuery(q, baseMatch);
  const skip = (q.page - 1) * q.limit;

  const [docs, total, summary, awaitingPaymentBookings] = await Promise.all([
    transactionsCol.find(filter).sort(transactionSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    transactionsCol.countDocuments(filter),
    summarizeTransactions(baseMatch),
    bookingsCol
      .find({ managerId: req.user.id, status: 'Completed', paymentStatus: { $in: AWAITING_PAYMENT_STATUSES } })
      .sort({ eventDate: 1 })
      .limit(20)
      .toArray(),
  ]);

  return ok(res, docs.map(serializeTransaction), 200, {
    pagination: paginationMeta(total, q.page, q.limit),
    summary: {
      ...summary,
      awaitingPaymentBookingsCount: await bookingsCol.countDocuments({ managerId: req.user.id, status: 'Completed', paymentStatus: { $in: AWAITING_PAYMENT_STATUSES } }),
    },
    awaitingPaymentBookings: awaitingPaymentBookings.map((booking) => serializeBooking(booking)),
  });
});

app.get('/api/manager/payments/awaiting', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const docs = await bookingsCol
    .find({ managerId: req.user.id, status: 'Completed', paymentStatus: { $in: AWAITING_PAYMENT_STATUSES } })
    .sort({ eventDate: 1 })
    .toArray();
  const totalAmount = roundMoney(docs.reduce((sum, booking) => sum + (Number(booking.totalAmount) || 0), 0));
  return ok(res, docs.map((booking) => serializeBooking(booking)), 200, {
    total: docs.length,
    totalAmount,
  });
});

app.get('/api/manager/payments/:transactionId', requireAuth, requireRole(ROLES.MANAGER), async (req, res) => {
  const { transactionId } = parse(z.object({ transactionId: z.string().trim().min(3).max(100) }), req.params);
  const transaction = await transactionsCol.findOne({ transactionId, managerId: req.user.id });
  if (!transaction) throw new ApiError(404, 'Transaction not found.');
  const booking = await bookingsCol.findOne({ _id: transaction.bookingId, managerId: req.user.id });
  return ok(res, {
    transaction: serializeTransaction(transaction),
    booking: booking
      ? {
          id: safeId(booking._id),
          bookingCode: booking.bookingCode,
          customerName: booking.customerName,
          packageName: booking.packageSnapshot?.packageName || '',
          eventDate: booking.eventDate,
          totalAmount: booking.totalAmount,
          status: booking.status,
          paymentStatus: booking.paymentStatus,
        }
      : null,
  });
});

/* ============================================================================
 * 19. ADMIN DASHBOARD APIs
 * ========================================================================== */

app.get('/api/admin/overview', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const monthKeys = lastNMonthKeys(12);
  const monthStart = startOfMonthsAgo(12);
  const activeIds = await getActiveManagerIds();

  const [
    roleRows,
    managerStatusRows,
    totalPackages,
    publishedPackages,
    [bookingFacets],
    transactionSummary,
    monthlyRevenueRows,
    monthlyBookingRows,
    topPackages,
    categoryDistributionRows,
    recentBookings,
    pendingApplications,
    openReports,
  ] = await Promise.all([
    users.aggregate([{ $group: { _id: '$role', count: { $sum: 1 } } }]).toArray(),
    managers.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
    packagesCol.countDocuments({ isDeleted: { $ne: true } }),
    packagesCol.countDocuments({
      isPublished: true,
      isDeleted: { $ne: true },
      managerId: { $in: activeIds },
    }),
    bookingsCol
      .aggregate([
        {
          $facet: {
            totals: [
              {
                $group: {
                  _id: null,
                  totalBookings: { $sum: 1 },
                  pendingRequests: { $sum: { $cond: [{ $eq: ['$status', 'Pending'] }, 1, 0] } },
                  confirmedBookings: { $sum: { $cond: [{ $in: ['$status', CONFIRMED_LIKE_STATUSES] }, 1, 0] } },
                  completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
                  awaitingPaymentCount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        1,
                        0,
                      ],
                    },
                  },
                  awaitingPaymentAmount: {
                    $sum: {
                      $cond: [
                        { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                        '$totalAmount',
                        0,
                      ],
                    },
                  },
                },
              },
            ],
            byStatus: [{ $group: { _id: '$status', count: { $sum: 1 } } }],
            byPaymentStatus: [
              { $group: { _id: '$paymentStatus', count: { $sum: 1 }, amount: { $sum: '$totalAmount' } } },
            ],
          },
        },
      ])
      .toArray(),
    summarizeTransactions({}),
    transactionsCol
      .aggregate([
        { $match: { status: 'Paid', paidAt: { $gte: monthStart } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m', date: '$paidAt', timezone: 'UTC' } },
            revenue: { $sum: '$amount' },
            transactions: { $sum: 1 },
          },
        },
      ])
      .toArray(),
    bookingsCol
      .aggregate([
        { $match: { createdAt: { $gte: monthStart } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m', date: '$createdAt', timezone: 'UTC' } },
            bookings: { $sum: 1 },
            completed: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
          },
        },
      ])
      .toArray(),
    bookingsCol
      .aggregate([
        {
          $group: {
            _id: '$packageId',
            packageName: { $first: '$packageSnapshot.packageName' },
            managerBusinessName: { $first: '$managerBusinessName' },
            bookings: { $sum: 1 },
            completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            paidRevenue: { $sum: { $cond: [{ $eq: ['$paymentStatus', 'Paid'] }, '$totalAmount', 0] } },
          },
        },
        { $sort: { bookings: -1, paidRevenue: -1 } },
        { $limit: 5 },
      ])
      .toArray(),
    categories
      .aggregate([
        {
          $lookup: {
            from: 'packages',
            let: { categoryId: '$_id' },
            pipeline: [
              {
                $match: {
                  $expr: { $eq: ['$categoryId', '$$categoryId'] },
                  isDeleted: { $ne: true },
                },
              },
              { $count: 'count' },
            ],
            as: 'packageStats',
          },
        },
        {
          $project: {
            name: 1,
            isActive: 1,
            packageCount: { $ifNull: [{ $arrayElemAt: ['$packageStats.count', 0] }, 0] },
          },
        },
        { $sort: { packageCount: -1, name: 1 } },
      ])
      .toArray(),
    bookingsCol.find({}).sort({ createdAt: -1 }).limit(5).toArray(),
    applicationsCol.countDocuments({ status: 'Pending' }),
    reportsCol.countDocuments({ status: 'Open' }),
  ]);

  const roleCounts = { customer: 0, manager: 0, admin: 0 };
  for (const row of roleRows) {
    const role = ALL_ROLES.includes(row._id) ? row._id : ROLES.CUSTOMER;
    roleCounts[role] += row.count;
  }
  const managerStatusCounts = { active: 0, inactive: 0 };
  for (const row of managerStatusRows) if (row._id in managerStatusCounts) managerStatusCounts[row._id] = row.count;

  const totals = bookingFacets?.totals?.[0] || {
    totalBookings: 0,
    pendingRequests: 0,
    confirmedBookings: 0,
    completedEvents: 0,
    awaitingPaymentCount: 0,
    awaitingPaymentAmount: 0,
  };

  const bookingPaymentByStatus = Object.fromEntries(PAYMENT_STATUSES.map((status) => [status, { count: 0, amount: 0 }]));
  for (const row of bookingFacets?.byPaymentStatus || []) {
    if (bookingPaymentByStatus[row._id]) {
      bookingPaymentByStatus[row._id] = { count: row.count, amount: roundMoney(row.amount) };
    }
  }

  return ok(res, {
    stats: {
      totalCustomers: roleCounts.customer,
      totalManagers: roleCounts.manager,
      activeManagers: managerStatusCounts.active,
      inactiveManagers: managerStatusCounts.inactive,
      totalAdmins: roleCounts.admin,
      totalUsers: roleCounts.customer + roleCounts.manager + roleCounts.admin,
      totalPackages,
      publishedPackages,
      totalBookings: totals.totalBookings,
      pendingRequests: totals.pendingRequests,
      confirmedBookings: totals.confirmedBookings,
      totalCompletedEvents: totals.completedEvents,
      completedEventsAwaitingPayment: totals.awaitingPaymentCount,
      awaitingPaymentAmount: roundMoney(totals.awaitingPaymentAmount),
      totalRevenueReceived: transactionSummary.totalReceived,
      successfulTransactions: transactionSummary.successfulTransactions,
      pendingPartnerApplications: pendingApplications,
      openReports,
    },
    bookingStatusDistribution: (bookingFacets?.byStatus || []).map((row) => ({ status: row._id, count: row.count })),
    bookingPaymentStatusDistribution: PAYMENT_STATUSES.map((status) => ({
      paymentStatus: status,
      count: bookingPaymentByStatus[status].count,
      amount: bookingPaymentByStatus[status].amount,
    })),
    transactionSummary,
    monthlyRevenue: fillMonthlySeries(monthKeys, monthlyRevenueRows, (month, row) => ({
      month,
      revenue: roundMoney(row.revenue || 0),
      transactions: row.transactions || 0,
    })),
    monthlyBookings: fillMonthlySeries(monthKeys, monthlyBookingRows, (month, row) => ({
      month,
      bookings: row.bookings || 0,
      completed: row.completed || 0,
    })),
    topPackages: topPackages.map((row) => ({
      packageId: safeId(row._id),
      packageName: row.packageName || 'Catering Package',
      managerBusinessName: row.managerBusinessName || '',
      bookings: row.bookings,
      completedEvents: row.completedEvents,
      paidRevenue: roundMoney(row.paidRevenue || 0),
    })),
    categoryDistribution: categoryDistributionRows.map((row) => ({
      categoryId: safeId(row._id),
      name: row.name,
      isActive: row.isActive !== false,
      packageCount: row.packageCount || 0,
    })),
    recentBookings: recentBookings.map((booking) => serializeBooking(booking)),
  });
});

/* ------------------------ Admin: Manage Managers -------------------------- */

app.get('/api/admin/managers', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminManagerQuerySchema, req.query);
  const skip = (q.page - 1) * q.limit;
  const pipeline = [];

  if (q.status && q.status !== 'all') pipeline.push({ $match: { status: q.status } });
  pipeline.push(
    { $lookup: { from: 'user', localField: 'userId', foreignField: '_id', as: 'userDoc' } },
    { $unwind: { path: '$userDoc', preserveNullAndEmptyArrays: true } },
  );
  if (q.search) {
    pipeline.push({
      $match: {
        $or: [
          { businessName: { $regex: escapeRegex(q.search), $options: 'i' } },
          { 'userDoc.name': { $regex: escapeRegex(q.search), $options: 'i' } },
          { 'userDoc.email': { $regex: escapeRegex(q.search), $options: 'i' } },
        ],
      },
    });
  }
  pipeline.push(
    {
      $lookup: {
        from: 'packages',
        let: { managerId: '$userId' },
        pipeline: [
          {
            $match: {
              $expr: { $eq: ['$managerId', '$$managerId'] },
              isDeleted: { $ne: true },
            },
          },
          { $count: 'count' },
        ],
        as: 'packageStats',
      },
    },
    {
      $lookup: {
        from: 'bookings',
        let: { managerId: '$userId' },
        pipeline: [
          { $match: { $expr: { $eq: ['$managerId', '$$managerId'] } } },
          {
            $group: {
              _id: null,
              totalBookings: { $sum: 1 },
              completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            },
          },
        ],
        as: 'bookingStats',
      },
    },
    {
      $lookup: {
        from: 'transactions',
        let: { managerId: '$userId' },
        pipeline: [
          {
            $match: {
              $expr: { $and: [{ $eq: ['$managerId', '$$managerId'] }, { $eq: ['$status', 'Paid'] }] },
            },
          },
          { $group: { _id: null, totalRevenueReceived: { $sum: '$amount' }, successfulTransactions: { $sum: 1 } } },
        ],
        as: 'revenueStats',
      },
    },
    {
      $addFields: {
        packageCount: { $ifNull: [{ $arrayElemAt: ['$packageStats.count', 0] }, 0] },
        totalBookings: { $ifNull: [{ $arrayElemAt: ['$bookingStats.totalBookings', 0] }, 0] },
        completedEvents: { $ifNull: [{ $arrayElemAt: ['$bookingStats.completedEvents', 0] }, 0] },
        totalRevenueReceived: { $ifNull: [{ $arrayElemAt: ['$revenueStats.totalRevenueReceived', 0] }, 0] },
        successfulTransactions: { $ifNull: [{ $arrayElemAt: ['$revenueStats.successfulTransactions', 0] }, 0] },
      },
    },
    { $project: { packageStats: 0, bookingStats: 0, revenueStats: 0 } },
    { $sort: { createdAt: -1 } },
    {
      $facet: {
        data: [{ $skip: skip }, { $limit: q.limit }],
        total: [{ $count: 'count' }],
      },
    },
  );

  const [result] = await managers.aggregate(pipeline).toArray();
  const data = (result?.data || []).map((doc) => ({
    ...serializeManagerProfile(doc),
    user: doc.userDoc ? serializeUser(doc.userDoc) : null,
    stats: {
      packageCount: doc.packageCount || 0,
      totalBookings: doc.totalBookings || 0,
      completedEvents: doc.completedEvents || 0,
      totalRevenueReceived: roundMoney(doc.totalRevenueReceived || 0),
      successfulTransactions: doc.successfulTransactions || 0,
    },
  }));

  return ok(res, data, 200, { pagination: paginationMeta(result?.total?.[0]?.count || 0, q.page, q.limit) });
});

app.post('/api/admin/managers', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const body = parse(adminCreateManagerSchema, req.body);
  const existing = await users.findOne({ email: body.email });
  if (existing) throw new ApiError(409, 'An account with this email already exists.');

  let signUpResult;
  try {
    signUpResult = await auth.api.signUpEmail({
      body: { name: body.name, email: body.email, password: body.password },
    });
  } catch (error) {
    const message = String(error?.body?.message || error?.message || 'Could not create the manager account.');
    if (/exist/i.test(message)) throw new ApiError(409, 'An account with this email already exists.');
    console.error('[admin] Manager sign-up failed:', message);
    throw new ApiError(400, message);
  }

  const userId = signUpResult?.user?.id;
  if (!userId) throw new ApiError(500, 'Could not create the manager account. Please try again.');

  try {
    const now = new Date();
    await users.updateOne(
      { _id: userId },
      {
        $set: {
          role: ROLES.MANAGER,
          emailVerified: true,
          phone: body.contactNumber,
          address: body.address || '',
          updatedAt: now,
        },
      },
    );
    // Do not leave a stray session created by the server-side sign-up call.
    await sessions.deleteMany({ userId });

    const profile = await ensureManagerProfile(
      { id: userId, name: body.name, phone: body.contactNumber, address: body.address || '', image: body.businessImage || '' },
      {
        businessName: body.businessName,
        description: body.description || '',
        contactNumber: body.contactNumber,
        address: body.address || '',
        businessImage: body.businessImage || '',
      },
    );
    const userDoc = await users.findOne({ _id: userId });

    await notify({
      userId,
      type: 'account_created',
      title: 'Your catering partner account is ready',
      message: 'An administrator created a manager account for your catering business. Sign in to complete your business profile and publish packages.',
      link: '/dashboard/manager/profile',
    });
    queueEmail({
      to: body.email,
      subject: 'Your CaterPro catering partner account is ready',
      text: `Hello ${body.name}, an administrator created a catering manager account for ${body.businessName}. Sign in at ${PRIMARY_CLIENT_URL}/login with your email and the password shared with you by the admin.`,
      html: emailLayout(
        'Your catering partner account is ready',
        [
          `Hello ${body.name},`,
          `An administrator created a catering manager account for "${body.businessName}".`,
          'You can now sign in with your email and the password shared with you by the admin, then start publishing your catering packages.',
        ],
        '/login',
      ),
    });

    return ok(
      res,
      { manager: { ...serializeManagerProfile(profile), user: serializeUser(userDoc) } },
      201,
    );
  } catch (error) {
    // Compensating cleanup because standalone MongoDB does not support multi-document transactions.
    await Promise.allSettled([
      users.deleteOne({ _id: userId }),
      sessions.deleteMany({ userId }),
      accounts.deleteMany({ userId }),
      verifications.deleteMany({ userId }),
      managers.deleteOne({ userId }),
    ]);
    console.error('[admin] Manager creation rolled back:', error.message);
    if (error instanceof ApiError) throw error;
    throw new ApiError(500, 'Could not finish creating the manager account. Please try again.');
  }
});

app.get('/api/admin/managers/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(z.object({ id: z.string().trim().min(1).max(128) }), req.params);
  const managerDoc = await managers.findOne({ userId: id });
  if (!managerDoc) throw new ApiError(404, 'Catering manager not found.');
  const userDoc = await users.findOne({ _id: id });

  const [packageDocs, recentBookings, bookingStatsRows, revenueRows, ratingRows] = await Promise.all([
    packagesCol.find({ managerId: id, isDeleted: { $ne: true } }).sort({ createdAt: -1 }).limit(50).toArray(),
    bookingsCol.find({ managerId: id }).sort({ createdAt: -1 }).limit(10).toArray(),
    bookingsCol
      .aggregate([
        { $match: { managerId: id } },
        {
          $group: {
            _id: null,
            totalBookings: { $sum: 1 },
            completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            awaitingPaymentCount: {
              $sum: {
                $cond: [
                  { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                  1,
                  0,
                ],
              },
            },
            awaitingPaymentAmount: {
              $sum: {
                $cond: [
                  { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                  '$totalAmount',
                  0,
                ],
              },
            },
          },
        },
      ])
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { managerId: id, status: 'Paid' } },
        { $group: { _id: null, totalRevenueReceived: { $sum: '$amount' }, successfulTransactions: { $sum: 1 } } },
      ])
      .toArray(),
    reviewsCol
      .aggregate([
        { $match: { managerId: id } },
        { $group: { _id: null, averageRating: { $avg: '$rating' }, reviewCount: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const packages = await decoratePackageDocs(packageDocs, { managerMode: 'none' });
  const bookingStats = bookingStatsRows[0] || {};
  const revenue = revenueRows[0] || {};

  return ok(res, {
    manager: { ...serializeManagerProfile(managerDoc), user: userDoc ? serializeUser(userDoc) : null },
    stats: {
      packageCount: packages.length,
      totalBookings: bookingStats.totalBookings || 0,
      completedEvents: bookingStats.completedEvents || 0,
      awaitingPaymentCount: bookingStats.awaitingPaymentCount || 0,
      awaitingPaymentAmount: roundMoney(bookingStats.awaitingPaymentAmount || 0),
      totalRevenueReceived: roundMoney(revenue.totalRevenueReceived || 0),
      successfulTransactions: revenue.successfulTransactions || 0,
      averageRating: roundRating(ratingRows[0]?.averageRating || 0),
      reviewCount: ratingRows[0]?.reviewCount || 0,
    },
    packages,
    recentBookings: recentBookings.map((booking) => serializeBooking(booking)),
  });
});

app.patch('/api/admin/managers/:id', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(z.object({ id: z.string().trim().min(1).max(128) }), req.params);
  const body = parse(managerAdminUpdateSchema, req.body);
  const update = {};
  for (const key of ['businessName', 'description', 'contactNumber', 'address', 'businessImage']) {
    if (body[key] !== undefined) update[key] = body[key];
  }
  if (!Object.keys(update).length) throw new ApiError(400, 'No business fields were provided to update.');
  update.updatedAt = new Date();
  const updated = await managers.findOneAndUpdate({ userId: id }, { $set: update }, { returnDocument: 'after' });
  if (!updated) throw new ApiError(404, 'Catering manager not found.');
  return ok(res, serializeManagerProfile(updated));
});

app.patch('/api/admin/managers/:id/status', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(z.object({ id: z.string().trim().min(1).max(128) }), req.params);
  const body = parse(managerStatusSchema, req.body);
  const managerDoc = await managers.findOne({ userId: id });
  if (!managerDoc) throw new ApiError(404, 'Catering manager not found.');

  const now = new Date();
  const updated = await managers.findOneAndUpdate(
    { userId: id },
    { $set: { status: body.status, updatedAt: now } },
    { returnDocument: 'after' },
  );

  if (body.status === 'inactive') {
    // Deleting auth sessions immediately logs the manager out of BetterAuth too.
    await sessions.deleteMany({ userId: id });
  }

  await notify({
    userId: id,
    type: 'manager_status_changed',
    title: body.status === 'active' ? 'Manager account activated' : 'Manager account deactivated',
    message:
      body.status === 'active'
        ? 'Your catering manager account has been activated by an admin. You can now manage packages and bookings.'
        : 'Your catering manager account has been deactivated by an admin. Please contact the platform admin.',
    link: body.status === 'active' ? '/dashboard/manager' : '/',
  });

  return ok(res, serializeManagerProfile(updated));
});

/* ------------------------ Admin: Manage Customers ------------------------- */

app.get('/api/admin/customers', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminCustomerQuerySchema, req.query);
  const skip = (q.page - 1) * q.limit;
  const pipeline = [];
  if (q.role && q.role !== 'all') {
    pipeline.push({ $match: { role: q.role } });
  } else {
    // "Everyone" in the admin directory shows the whole platform directory.
    pipeline.push({ $match: { role: { $in: ALL_ROLES } } });
  }
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: 'i' };
    pipeline.push({
      $match: {
        $or: [{ name: rx }, { email: rx }, { phone: rx }],
      },
    });
  }
  pipeline.push(
    {
      $lookup: {
        from: 'bookings',
        let: { customerId: '$_id' },
        pipeline: [
          { $match: { $expr: { $eq: ['$customerId', '$$customerId'] } } },
          {
            $group: {
              _id: null,
              totalBookings: { $sum: 1 },
              completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
              totalPaid: { $sum: { $cond: [{ $eq: ['$paymentStatus', 'Paid'] }, '$totalAmount', 0] } },
            },
          },
        ],
        as: 'bookingStats',
      },
    },
    {
      $addFields: {
        totalBookings: { $ifNull: [{ $arrayElemAt: ['$bookingStats.totalBookings', 0] }, 0] },
        completedEvents: { $ifNull: [{ $arrayElemAt: ['$bookingStats.completedEvents', 0] }, 0] },
        totalPaid: { $ifNull: [{ $arrayElemAt: ['$bookingStats.totalPaid', 0] }, 0] },
      },
    },
    { $project: { bookingStats: 0 } },
    { $sort: { createdAt: -1 } },
    { $facet: { data: [{ $skip: skip }, { $limit: q.limit }], total: [{ $count: 'count' }] } },
  );

  const [result] = await users.aggregate(pipeline).toArray();
  const data = (result?.data || []).map((doc) => ({
    ...serializeUser(doc),
    stats: {
      totalBookings: doc.totalBookings || 0,
      completedEvents: doc.completedEvents || 0,
      totalPaid: roundMoney(doc.totalPaid || 0),
    },
  }));
  return ok(res, data, 200, { pagination: paginationMeta(result?.total?.[0]?.count || 0, q.page, q.limit) });
});

app.get('/api/admin/customers/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(z.object({ id: z.string().trim().min(1).max(128) }), req.params);
  const userDoc = await users.findOne({ _id: id });
  if (!userDoc) throw new ApiError(404, 'User not found.');

  const [bookingStatsRows, revenueRows, recentBookings, wishlistCount, managerProfile] = await Promise.all([
    bookingsCol
      .aggregate([
        { $match: { customerId: id } },
        {
          $group: {
            _id: null,
            totalBookings: { $sum: 1 },
            completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            awaitingPaymentCount: {
              $sum: {
                $cond: [
                  { $and: [{ $eq: ['$status', 'Completed'] }, { $in: ['$paymentStatus', AWAITING_PAYMENT_STATUSES] }] },
                  1,
                  0,
                ],
              },
            },
          },
        },
      ])
      .toArray(),
    transactionsCol
      .aggregate([
        { $match: { customerId: id, status: 'Paid' } },
        { $group: { _id: null, totalAmountPaid: { $sum: '$amount' }, successfulTransactions: { $sum: 1 } } },
      ])
      .toArray(),
    bookingsCol.find({ customerId: id }).sort({ createdAt: -1 }).limit(10).toArray(),
    wishlistsCol.countDocuments({ userId: id }),
    managers.findOne({ userId: id }),
  ]);

  const bookingStats = bookingStatsRows[0] || {};
  const revenue = revenueRows[0] || {};
  return ok(res, {
    user: serializeUser(userDoc),
    managerProfile: managerProfile ? serializeManagerProfile(managerProfile) : null,
    stats: {
      totalBookings: bookingStats.totalBookings || 0,
      completedEvents: bookingStats.completedEvents || 0,
      awaitingPaymentCount: bookingStats.awaitingPaymentCount || 0,
      totalAmountPaid: roundMoney(revenue.totalAmountPaid || 0),
      successfulTransactions: revenue.successfulTransactions || 0,
      wishlistCount,
    },
    recentBookings: recentBookings.map((booking) => serializeBooking(booking)),
  });
});

app.patch('/api/admin/customers/:id/role', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(z.object({ id: z.string().trim().min(1).max(128) }), req.params);
  const body = parse(roleChangeSchema, req.body);

  const target = await users.findOne({ _id: id });
  if (!target) throw new ApiError(404, 'User not found.');
  const oldRole = ALL_ROLES.includes(target.role) ? target.role : ROLES.CUSTOMER;

  if (id === req.user.id) throw new ApiError(400, 'You cannot change your own role.');
  if (oldRole === body.role) throw new ApiError(400, `This user already has the ${oldRole} role.`);

  if (oldRole === ROLES.ADMIN) {
    const adminCount = await users.countDocuments({ role: ROLES.ADMIN });
    if (adminCount <= 1) throw new ApiError(400, 'The role of the last remaining admin cannot be changed.');
  }

  if (oldRole === ROLES.MANAGER && body.role !== ROLES.MANAGER) {
    const unresolvedBookings = await bookingsCol.countDocuments({
      managerId: id,
      status: { $in: ACTIVE_BOOKING_STATUSES },
    });
    if (unresolvedBookings > 0) {
      throw new ApiError(
        409,
        `This manager still has ${unresolvedBookings} unresolved booking(s) (Pending, Confirmed, Preparation or In Progress). Resolve or complete them before changing the role.`,
      );
    }
  }

  const now = new Date();
  await users.updateOne({ _id: id }, { $set: { role: body.role, updatedAt: now } });

  let managerProfile = null;
  if (body.role === ROLES.MANAGER) {
    managerProfile = await ensureManagerProfile({
      id,
      name: target.name,
      phone: target.phone || '',
      address: target.address || '',
      image: target.image || '',
    });
  }

  if (oldRole === ROLES.MANAGER && body.role !== ROLES.MANAGER) {
    await managers.updateOne({ userId: id }, { $set: { status: 'inactive', updatedAt: now } });
    // Hide their catalogue immediately but keep the records for history if re-promoted later.
    await packagesCol.updateMany(
      { managerId: id, isDeleted: { $ne: true } },
      { $set: { isPublished: false, isFeatured: false, updatedAt: now } },
    );
    await sessions.deleteMany({ userId: id });
  }

  await notify({
    userId: id,
    type: 'role_changed',
    title: 'Your CaterPro role was updated',
    message: `An administrator changed your account role to ${body.role}.`,
    link: body.role === ROLES.ADMIN ? '/dashboard/admin' : body.role === ROLES.MANAGER ? '/dashboard/manager' : '/dashboard/customer',
  });

  const updatedUser = await users.findOne({ _id: id });
  return ok(res, {
    user: serializeUser(updatedUser),
    managerProfile: managerProfile ? serializeManagerProfile(managerProfile) : null,
    previousRole: oldRole,
    newRole: body.role,
  });
});

/* ------------------------ Admin: Manage Packages -------------------------- */

app.get('/api/admin/packages', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminPackageQuerySchema, req.query);
  const filter = {};
  if (q.includeDeleted !== 'true') filter.isDeleted = { $ne: true };
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: 'i' };
    filter.$or = [{ name: rx }, { description: rx }];
  }
  if (q.managerId) filter.managerId = q.managerId;
  if (q.isPublished !== undefined) filter.isPublished = q.isPublished === 'true';
  if (q.category) {
    const categoryFilter = await resolveCategoryFilter(q.category);
    if (!categoryFilter) return ok(res, [], 200, { pagination: paginationMeta(0, q.page, q.limit) });
    filter.categoryId = categoryFilter;
  }

  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    packagesCol.find(filter).sort(sortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    packagesCol.countDocuments(filter),
  ]);
  const data = await decoratePackageDocs(docs, { managerMode: 'admin' });
  return ok(res, data, 200, { pagination: paginationMeta(total, q.page, q.limit) });
});

app.get('/api/admin/packages/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const doc = await packagesCol.findOne({ _id: new ObjectId(id) });
  if (!doc) throw new ApiError(404, 'Catering package not found.');
  const data = await getOneDecoratedPackage(doc, { managerMode: 'admin' });
  const [bookingStatsRows] = await Promise.all([
    bookingsCol
      .aggregate([
        { $match: { packageId: doc._id } },
        {
          $group: {
            _id: null,
            totalBookings: { $sum: 1 },
            completedEvents: { $sum: { $cond: [{ $eq: ['$status', 'Completed'] }, 1, 0] } },
            paidRevenue: { $sum: { $cond: [{ $eq: ['$paymentStatus', 'Paid'] }, '$totalAmount', 0] } },
          },
        },
      ])
      .toArray(),
  ]);
  const stats = bookingStatsRows[0] || { totalBookings: 0, completedEvents: 0, paidRevenue: 0 };
  data.stats = {
    totalBookings: stats.totalBookings || 0,
    completedEvents: stats.completedEvents || 0,
    paidRevenue: roundMoney(stats.paidRevenue || 0),
  };
  return ok(res, data);
});

app.patch('/api/admin/packages/:id', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(packageUpdateSchema, req.body);
  if (!Object.keys(body).length) throw new ApiError(400, 'No package fields were provided to update.');

  const existing = await packagesCol.findOne({ _id: new ObjectId(id) });
  if (!existing) throw new ApiError(404, 'Catering package not found.');

  const update = { updatedAt: new Date() };
  for (const key of ['name', 'description', 'additionalInfo', 'minGuests', 'isPublished', 'isFeatured']) {
    if (body[key] !== undefined) update[key] = body[key];
  }
  if (body.pricePerPerson !== undefined) update.pricePerPerson = roundMoney(body.pricePerPerson);
  if (body.categoryId !== undefined) update.categoryId = (await getExistingCategoryOrThrow(body.categoryId))._id;

  if (body.image !== undefined || body.images !== undefined) {
    const existingImages = Array.isArray(existing.images) && existing.images.length
      ? existing.images
      : [existing.image].filter(Boolean);
    let primaryImage = body.image !== undefined ? body.image : existing.image;
    if (body.image === undefined && body.images !== undefined) {
      if (body.images.length && !body.images.includes(primaryImage)) primaryImage = body.images[0];
    }
    const gallerySource = body.images !== undefined ? body.images : existingImages;
    update.image = primaryImage;
    update.images = [...new Set([primaryImage, ...gallerySource].filter(Boolean))].slice(0, 6);
  }

  if (body.menuItems !== undefined) {
    update.menuItems = body.menuItems.map((item) => ({
      _id: new ObjectId(),
      name: item.name,
      description: item.description,
      category: item.category,
      image: item.image || '',
    }));
  }

  const updated = await packagesCol.findOneAndUpdate(
    { _id: existing._id },
    { $set: update },
    { returnDocument: 'after' },
  );
  return ok(res, await getOneDecoratedPackage(updated, { managerMode: 'admin' }));
});

app.patch('/api/admin/packages/:id/visibility', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(packageVisibilitySchema, req.body);
  const updated = await packagesCol.findOneAndUpdate(
    { _id: new ObjectId(id), isDeleted: { $ne: true } },
    { $set: { isPublished: body.isPublished, updatedAt: new Date() } },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Catering package not found.');
  return ok(res, await getOneDecoratedPackage(updated, { managerMode: 'admin' }));
});

app.delete('/api/admin/packages/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const now = new Date();
  const updated = await packagesCol.findOneAndUpdate(
    { _id: new ObjectId(id), isDeleted: { $ne: true } },
    { $set: { isDeleted: true, isPublished: false, isFeatured: false, deletedAt: now, updatedAt: now } },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Catering package not found.');
  return ok(res, {
    id: safeId(updated._id),
    deleted: true,
    message: 'Package removed from the platform. Existing bookings retain their saved snapshot.',
  });
});

/* ----------------------- Admin: Manage Categories ------------------------- */

app.get('/api/admin/categories', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminCategoryQuerySchema, req.query);
  const filter = q.search ? { name: { $regex: escapeRegex(q.search), $options: 'i' } } : {};
  const skip = (q.page - 1) * q.limit;
  const [docs, total, countRows] = await Promise.all([
    categories.find(filter).sort({ order: 1, name: 1 }).skip(skip).limit(q.limit).toArray(),
    categories.countDocuments(filter),
    packagesCol.aggregate([{ $group: { _id: '$categoryId', packageCount: { $sum: 1 } } }]).toArray(),
  ]);
  const countMap = new Map(countRows.map((row) => [safeId(row._id), row.packageCount]));
  return ok(
    res,
    docs.map((category) => serializeCategory(category, countMap.get(safeId(category._id)) || 0)),
    200,
    { pagination: paginationMeta(total, q.page, q.limit) },
  );
});

app.post('/api/admin/categories', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const body = parse(categoryCreateSchema, req.body);
  const slug = slugify(body.name) || `category-${crypto.randomBytes(4).toString('hex')}`;
  const duplicate = await categories.findOne({ $or: [{ slug }, { name: { $regex: `^${escapeRegex(body.name)}$`, $options: 'i' } }] });
  if (duplicate) throw new ApiError(409, 'A category with a similar name already exists.');

  const now = new Date();
  const doc = {
    name: body.name,
    slug,
    description: body.description,
    image: body.image || '',
    icon: body.icon || '',
    isActive: body.isActive,
    order: body.order,
    createdAt: now,
    updatedAt: now,
  };
  const result = await categories.insertOne(doc);
  return ok(res, serializeCategory({ ...doc, _id: result.insertedId }, 0), 201);
});

app.patch('/api/admin/categories/:id', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(categoryUpdateSchema, req.body);
  const update = {};
  for (const key of ['name', 'description', 'icon', 'isActive', 'order']) {
    if (body[key] !== undefined) update[key] = body[key];
  }
  if (body.image !== undefined) update.image = body.image;
  if (!Object.keys(update).length) throw new ApiError(400, 'No category fields were provided to update.');

  if (body.name !== undefined) {
    const clash = await categories.findOne({
      _id: { $ne: new ObjectId(id) },
      name: { $regex: `^${escapeRegex(body.name)}$`, $options: 'i' },
    });
    if (clash) throw new ApiError(409, 'A category with a similar name already exists.');
  }

  update.updatedAt = new Date();
  const updated = await categories.findOneAndUpdate(
    { _id: new ObjectId(id) },
    { $set: update },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Category not found.');
  const packageCount = await packagesCol.countDocuments({ categoryId: updated._id });
  return ok(res, serializeCategory(updated, packageCount));
});

app.delete('/api/admin/categories/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const categoryId = new ObjectId(id);
  const category = await categories.findOne({ _id: categoryId });
  if (!category) throw new ApiError(404, 'Category not found.');

  const packageCount = await packagesCol.countDocuments({ categoryId });
  if (packageCount > 0) {
    throw new ApiError(
      409,
      `This category is used by ${packageCount} package(s). Reassign or delete those packages, or deactivate the category instead.`,
    );
  }
  await categories.deleteOne({ _id: categoryId });
  return ok(res, { id, deleted: true });
});

/* ------------------------ Admin: Manage Bookings -------------------------- */

app.get('/api/admin/bookings', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminBookingQuerySchema, req.query);
  const filter = bookingFilterFromQuery(q, {});
  if (q.managerId) filter.managerId = q.managerId;
  if (q.flagged === 'true') filter.flagged = true;
  else if (q.flagged === 'false') filter.flagged = { $ne: true };
  const eventDateRange = parseDateRange(q.eventDateFrom, q.eventDateTo);
  if (eventDateRange) filter.eventDate = eventDateRange;

  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    bookingsCol.find(filter).sort(bookingSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    bookingsCol.countDocuments(filter),
  ]);

  return ok(
    res,
    docs.map((booking) => serializeBooking(booking, { adminNote: booking.adminNote || '' })),
    200,
    {
      pagination: paginationMeta(total, q.page, q.limit),
    },
  );
});

app.patch('/api/admin/bookings/:id/flag', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(bookingFlagSchema, req.body);
  const now = new Date();

  const setFields = body.flagged
    ? {
        flagged: true,
        flagReason: body.reason,
        flaggedAt: now,
        flaggedBy: req.user.id,
        ...(body.note ? { adminNote: body.note } : {}),
        updatedAt: now,
      }
    : {
        flagged: false,
        flagReason: '',
        flaggedAt: null,
        flaggedBy: '',
        updatedAt: now,
      };

  const updated = await bookingsCol.findOneAndUpdate(
    { _id: new ObjectId(id) },
    {
      $set: setFields,
      $push: {
        statusHistory: {
          status: 'FlagUpdated',
          changedBy: 'admin',
          changedById: req.user.id,
          changedAt: now,
          note: body.flagged ? `Booking flagged for review: ${body.reason}` : 'Admin review flag removed',
        },
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Booking not found.');

  if (body.flagged) {
    await notify({
      userId: updated.managerId,
      type: 'booking_flagged',
      title: 'Booking flagged for admin review',
      message: `Booking ${updated.bookingCode} was flagged for review by a platform admin.`,
      link: `/dashboard/manager/bookings/${id}`,
    });
  }

  return ok(res, serializeBooking(updated, { adminNote: updated.adminNote || '' }));
});

app.get('/api/admin/bookings/:id', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const booking = await bookingsCol.findOne({ _id: new ObjectId(id) });
  if (!booking) throw new ApiError(404, 'Booking not found.');

  const [transactionDocs, reportDocs] = await Promise.all([
    transactionsCol.find({ bookingId: booking._id }).sort({ createdAt: -1 }).toArray(),
    reportsCol.find({ bookingId: booking._id }).sort({ createdAt: -1 }).toArray(),
  ]);

  return ok(
    res,
    serializeBooking(booking, {
      transactions: transactionDocs.map(serializeTransaction),
      reports: reportDocs.map((report) => ({
        id: safeId(report._id),
        reportedBy: report.reportedBy,
        reporterName: report.reporterName || '',
        reporterRole: report.reporterRole || '',
        reason: report.reason,
        details: report.details,
        status: report.status,
        adminNote: report.adminNote || '',
        resolvedBy: report.resolvedBy || '',
        resolvedAt: report.resolvedAt || null,
        createdAt: report.createdAt || null,
      })),
      adminNote: booking.adminNote || '',
      canAdminCancel: booking.paymentStatus !== 'Paid' && ACTIVE_BOOKING_STATUSES.includes(booking.status),
    }),
  );
});

app.patch('/api/admin/bookings/:id/cancel', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(cancelBookingSchema, req.body);
  const bookingId = new ObjectId(id);
  const booking = await bookingsCol.findOne({ _id: bookingId });
  if (!booking) throw new ApiError(404, 'Booking not found.');
  if (booking.paymentStatus === 'Paid') throw new ApiError(409, 'A paid booking cannot be cancelled by an admin.');
  if (!ACTIVE_BOOKING_STATUSES.includes(booking.status)) {
    throw new ApiError(409, `Only active bookings can be cancelled. This booking is ${booking.status}.`);
  }

  const now = new Date();
  const setFields = {
    status: 'Cancelled',
    cancelledBy: 'admin',
    cancellationReason: body.reason,
    cancelledAt: now,
    updatedAt: now,
  };
  if (booking.paymentStatus === 'Pending') setFields.paymentStatus = 'Failed';

  const updated = await bookingsCol.findOneAndUpdate(
    { _id: bookingId, status: booking.status, paymentStatus: { $ne: 'Paid' } },
    {
      $set: setFields,
      $push: {
        statusHistory: {
          status: 'Cancelled',
          changedBy: 'admin',
          changedById: req.user.id,
          changedAt: now,
          note: `Cancelled by admin: ${body.reason}`,
        },
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(409, 'The booking changed while cancelling. Please refresh and try again.');

  await transactionsCol.updateMany(
    { bookingId, status: 'Pending' },
    {
      $set: { status: 'Cancelled', failureReason: 'Booking cancelled by admin', failedAt: now, updatedAt: now },
      $unset: { activeKey: '' },
    },
  );

  await Promise.allSettled([
    notify({
      userId: updated.customerId,
      type: 'booking_cancelled',
      title: 'Booking cancelled by admin',
      message: `Booking ${updated.bookingCode} was cancelled by a platform admin. Reason: ${body.reason}`,
      link: `/dashboard/customer/bookings/${bookingId}`,
    }),
    notify({
      userId: updated.managerId,
      type: 'booking_cancelled',
      title: 'Booking cancelled by admin',
      message: `Booking ${updated.bookingCode} was cancelled by a platform admin. Reason: ${body.reason}`,
      link: `/dashboard/manager/bookings/${bookingId}`,
    }),
  ]);

  return ok(res, serializeBooking(updated));
});

/* ----------------------- Admin: Manage Transactions ----------------------- */

app.get('/api/admin/transactions', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(adminTransactionQuerySchema, req.query);
  const base = {};
  if (q.managerId) base.managerId = q.managerId;
  if (q.customerId) base.customerId = q.customerId;
  const createdRange = parseDateRange(q.from, q.to);
  if (createdRange) base.createdAt = createdRange;

  const filter = transactionFilterFromQuery(q, base);
  const skip = (q.page - 1) * q.limit;
  const [docs, total, summary, allTime] = await Promise.all([
    transactionsCol.find(filter).sort(transactionSortToMongo(q.sort)).skip(skip).limit(q.limit).toArray(),
    transactionsCol.countDocuments(filter),
    summarizeTransactions(filter),
    summarizeTransactions({}),
  ]);

  return ok(res, docs.map(serializeTransaction), 200, {
    pagination: paginationMeta(total, q.page, q.limit),
    summary,
    platformSummary: allTime,
  });
});

app.get('/api/admin/transactions/:transactionId', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { transactionId } = parse(z.object({ transactionId: z.string().trim().min(3).max(100) }), req.params);
  let transaction = await transactionsCol.findOne({ transactionId });
  if (!transaction && /^[a-f\d]{24}$/i.test(transactionId)) {
    transaction = await transactionsCol.findOne({ _id: new ObjectId(transactionId) });
  }
  if (!transaction) throw new ApiError(404, 'Transaction not found.');

  const [customerDoc, managerDoc, booking] = await Promise.all([
    users.findOne({ _id: transaction.customerId }),
    users.findOne({ _id: transaction.managerId }),
    bookingsCol.findOne({ _id: transaction.bookingId }),
  ]);

  return ok(res, {
    transaction: serializeTransaction(transaction),
    customer: customerDoc ? serializeUser(customerDoc) : null,
    manager: managerDoc ? serializeUser(managerDoc) : null,
    booking: booking
      ? {
          id: safeId(booking._id),
          bookingCode: booking.bookingCode,
          status: booking.status,
          paymentStatus: booking.paymentStatus,
          packageName: booking.packageSnapshot?.packageName || '',
          eventDate: booking.eventDate,
          guestCount: booking.guestCount,
          totalAmount: booking.totalAmount,
        }
      : null,
  });
});

app.post('/api/admin/transactions/:transactionId/refund', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { transactionId } = parse(z.object({ transactionId: z.string().trim().min(3).max(100) }), req.params);
  const body = parse(refundSchema, req.body);

  const now = new Date();
  const transaction = await transactionsCol.findOneAndUpdate(
    { transactionId, status: 'Paid' },
    {
      $set: {
        status: 'Refunded',
        refundReason: body.reason,
        refundReference: body.gatewayReference || '',
        refundedBy: req.user.id,
        refundedAt: now,
        updatedAt: now,
      },
      $unset: { activeKey: '' },
    },
    { returnDocument: 'after' },
  );
  if (!transaction) {
    const exists = await transactionsCol.findOne({ transactionId });
    if (!exists) throw new ApiError(404, 'Transaction not found.');
    throw new ApiError(409, `Only Paid transactions can be marked as refunded. This transaction is ${exists.status}.`);
  }

  await bookingsCol.updateOne(
    { _id: transaction.bookingId, paymentStatus: 'Paid' },
    { $set: { paymentStatus: 'Refunded', refundedAt: now, updatedAt: now } },
  );

  await Promise.allSettled([
    notify({
      userId: transaction.customerId,
      type: 'payment_refunded',
      title: 'Payment refunded',
      message: `Payment ${transaction.transactionId} of BDT ${Number(transaction.amount).toLocaleString('en-US')} for booking ${transaction.bookingCode} has been recorded as refunded.`,
      link: `/dashboard/customer/bookings/${safeId(transaction.bookingId)}`,
    }),
    notify({
      userId: transaction.managerId,
      type: 'payment_refunded',
      title: 'Transaction refunded by admin',
      message: `Transaction ${transaction.transactionId} for booking ${transaction.bookingCode} was marked refunded. Reason: ${body.reason}`,
      link: '/dashboard/manager/payments',
    }),
  ]);

  return ok(res, serializeTransaction(transaction));
});

/* -------------------- Admin: Partner Applications ------------------------- */

app.get('/api/admin/manager-applications', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(
    z.object({
      status: z.preprocess(emptyToUndefined, z.enum(['Pending', 'Approved', 'Rejected', 'all']).default('all')),
      page: pageSchema,
      limit: limitSchema(10, 50),
    }),
    req.query,
  );
  const filter = q.status === 'all' ? {} : { status: q.status };
  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    applicationsCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(q.limit).toArray(),
    applicationsCol.countDocuments(filter),
  ]);

  const applicantIds = [...new Set(docs.map((doc) => doc.applicantId))];
  const userDocs = applicantIds.length ? await users.find({ _id: { $in: applicantIds } }).toArray() : [];
  const userMap = new Map(userDocs.map((user) => [safeId(user._id), user]));

  const data = docs.map((doc) => {
    const applicant = userMap.get(doc.applicantId);
    return {
      ...serializeApplication(doc),
      applicant: applicant ? serializeUser(applicant) : null,
    };
  });
  return ok(res, data, 200, { pagination: paginationMeta(total, q.page, q.limit) });
});

app.patch('/api/admin/manager-applications/:id/approve', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(z.object({ adminNote: z.string().trim().max(500).optional().default('') }), req.body);
  const applicationId = new ObjectId(id);
  const application = await applicationsCol.findOne({ _id: applicationId });
  if (!application) throw new ApiError(404, 'Partner application not found.');
  if (application.status !== 'Pending') throw new ApiError(409, `This application has already been ${application.status.toLowerCase()}.`);

  const applicant = await users.findOne({ _id: application.applicantId });
  if (!applicant) throw new ApiError(404, 'Applicant account not found.');
  if ((applicant.role || ROLES.CUSTOMER) !== ROLES.CUSTOMER) {
    throw new ApiError(409, 'Only a customer account can be approved as a catering manager through an application.');
  }

  const now = new Date();
  const claimed = await applicationsCol.findOneAndUpdate(
    { _id: applicationId, status: 'Pending' },
    {
      $set: {
        status: 'Approved',
        adminNote: body.adminNote || '',
        reviewedBy: req.user.id,
        reviewedAt: now,
        updatedAt: now,
      },
    },
    { returnDocument: 'after' },
  );
  if (!claimed) throw new ApiError(409, 'This application has already been reviewed.');

  let profile;
  try {
    await users.updateOne({ _id: applicant._id }, { $set: { role: ROLES.MANAGER, updatedAt: now } });
    profile = await ensureManagerProfile(
      {
        id: safeId(applicant._id),
        name: applicant.name,
        phone: applicant.phone || '',
        address: applicant.address || '',
        image: applicant.image || '',
      },
      {
        businessName: application.businessName,
        description: application.description || '',
        contactNumber: application.contactNumber || '',
        address: application.address || '',
        businessImage: application.businessImage || '',
      },
    );
  } catch (error) {
    // Roll back the claim if the account could not be promoted.
    await applicationsCol.updateOne(
      { _id: applicationId, status: 'Approved' },
      { $set: { status: 'Pending', reviewedBy: '', reviewedAt: null, updatedAt: new Date() } },
    );
    throw error;
  }

  await notify({
    userId: safeId(applicant._id),
    type: 'partner_application_approved',
    title: 'Your catering partner application is approved',
    message: `Congratulations! "${application.businessName}" is now an authorized catering partner on CaterPro. You can access your manager dashboard and publish packages.`,
    link: '/dashboard/manager',
  });
  queueEmail({
    to: applicant.email,
    subject: 'Your CaterPro catering partner application is approved',
    text: `Congratulations ${applicant.name}! "${application.businessName}" is now an authorized catering partner on CaterPro. Sign in to access your manager dashboard.`,
    html: emailLayout(
      'Partner application approved',
      [
        `Hello ${applicant.name},`,
        `Congratulations! "${application.businessName}" is now an authorized catering partner on CaterPro.`,
        body.adminNote ? `Note from the admin: ${body.adminNote}` : 'You can now sign in to your manager dashboard and start publishing catering packages.',
      ],
      '/dashboard/manager',
    ),
  });

  return ok(res, {
    application: serializeApplication(claimed),
    managerProfile: serializeManagerProfile(profile),
  });
});

app.patch('/api/admin/manager-applications/:id/reject', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(z.object({ adminNote: z.string().trim().max(500).optional().default('') }), req.body);
  const applicationId = new ObjectId(id);
  const now = new Date();
  const updated = await applicationsCol.findOneAndUpdate(
    { _id: applicationId, status: 'Pending' },
    {
      $set: {
        status: 'Rejected',
        adminNote: body.adminNote || '',
        reviewedBy: req.user.id,
        reviewedAt: now,
        updatedAt: now,
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) {
    const exists = await applicationsCol.findOne({ _id: applicationId });
    if (!exists) throw new ApiError(404, 'Partner application not found.');
    throw new ApiError(409, `This application has already been ${exists.status.toLowerCase()}.`);
  }

  await notify({
    userId: updated.applicantId,
    type: 'partner_application_rejected',
    title: 'Your catering partner application was not approved',
    message: body.adminNote
      ? `Your partner application for "${updated.businessName}" was not approved. Note: ${body.adminNote}`
      : `Your partner application for "${updated.businessName}" was not approved at this time.`,
    link: '/dashboard/customer',
  });
  queueEmail({
    to: updated.applicantEmail,
    subject: 'Update on your CaterPro partner application',
    text: `Your application for "${updated.businessName}" was not approved at this time.${body.adminNote ? ` Note: ${body.adminNote}` : ''}`,
    html: emailLayout(
      'Partner application update',
      [
        `Hello ${updated.applicantName || 'there'},`,
        `Your catering partner application for "${updated.businessName}" was not approved at this time.`,
        body.adminNote ? `Note from the admin: ${body.adminNote}` : 'You may update your business details and apply again later.',
      ],
      '/dashboard/customer',
    ),
  });

  return ok(res, serializeApplication(updated));
});

/* ----------------------- Admin: Contact & Newsletter -------------------- */

const contactStatusSchema = z.object({
  status: z.preprocess(emptyToUndefined, z.enum(['New', 'Read', 'all']).default('all')),
  page: pageSchema,
  limit: limitSchema(10, 50),
});

const contactUpdateSchema = z.object({ status: z.enum(['New', 'Read']) });

app.get('/api/admin/contact-messages', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(contactStatusSchema, req.query);
  const filter = q.status === 'all' ? {} : { status: q.status };
  const skip = (q.page - 1) * q.limit;

  const [docs, total, statusRows] = await Promise.all([
    contactMessagesCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(q.limit).toArray(),
    contactMessagesCol.countDocuments(filter),
    contactMessagesCol.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
  ]);

  const counts = { New: 0, Read: 0 };
  for (const row of statusRows) if (row._id in counts) counts[row._id] = row.count;

  const data = docs.map((doc) => ({
    id: safeId(doc._id),
    name: doc.name || '',
    email: doc.email || '',
    subject: doc.subject || '',
    message: doc.message || '',
    status: doc.status || 'New',
    source: doc.source || 'contact-form',
    readAt: doc.readAt || null,
    createdAt: doc.createdAt || null,
  }));

  return ok(res, data, 200, { ...paginationMeta(total, q.page, q.limit), counts });
});

app.patch('/api/admin/contact-messages/:id', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(contactUpdateSchema, req.body);

  const now = new Date();
  const updated = await contactMessagesCol.findOneAndUpdate(
    { _id: new ObjectId(id) },
    {
      $set: {
        status: body.status,
        readAt: body.status === 'Read' ? now : null,
        updatedAt: now,
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Contact message not found.');

  return ok(res, {
    id: safeId(updated._id),
    status: updated.status,
    readAt: updated.readAt || null,
    updatedAt: updated.updatedAt || null,
  });
});

app.get('/api/admin/newsletter', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(paginationQuerySchema, req.query);
  const skip = (q.page - 1) * q.limit;
  const [docs, total] = await Promise.all([
    newsletterSubscribersCol
      .find({})
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(q.limit)
      .toArray(),
    newsletterSubscribersCol.countDocuments({}),
  ]);
  const data = docs.map((doc) => ({
    id: safeId(doc._id),
    email: doc.email || '',
    status: doc.status || 'subscribed',
    source: doc.source || 'footer',
    subscribedAt: doc.subscribedAt || doc.createdAt || null,
    createdAt: doc.createdAt || null,
  }));
  return ok(res, data, 200, paginationMeta(total, q.page, q.limit));
});

/* ----------------------- Admin: Reported Booking Issues ------------------- */

app.get('/api/admin/reports', requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const q = parse(
    z.object({
      status: z.preprocess(emptyToUndefined, z.enum(['Open', 'Resolved', 'Dismissed', 'all']).default('all')),
      page: pageSchema,
      limit: limitSchema(10, 50),
    }),
    req.query,
  );
  const filter = q.status === 'all' ? {} : { status: q.status };
  const skip = (q.page - 1) * q.limit;
  const [docs, total, statusRows] = await Promise.all([
    reportsCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(q.limit).toArray(),
    reportsCol.countDocuments(filter),
    reportsCol.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
  ]);

  const bookingIds = docs.map((doc) => doc.bookingId).filter(Boolean);
  const bookingDocs = bookingIds.length ? await bookingsCol.find({ _id: { $in: bookingIds } }).toArray() : [];
  const bookingMap = new Map(bookingDocs.map((booking) => [safeId(booking._id), booking]));

  const data = docs.map((doc) => {
    const booking = bookingMap.get(safeId(doc.bookingId));
    return {
      id: safeId(doc._id),
      bookingId: safeId(doc.bookingId),
      bookingCode: doc.bookingCode || booking?.bookingCode || '',
      booking: booking
        ? {
            id: safeId(booking._id),
            status: booking.status,
            paymentStatus: booking.paymentStatus,
            customerName: booking.customerName,
            managerBusinessName: booking.managerBusinessName,
            totalAmount: booking.totalAmount,
          }
        : null,
      reportedBy: doc.reportedBy,
      reporterName: doc.reporterName || '',
      reporterRole: doc.reporterRole || '',
      reason: doc.reason,
      details: doc.details,
      status: doc.status,
      adminNote: doc.adminNote || '',
      resolvedBy: doc.resolvedBy || '',
      resolvedAt: doc.resolvedAt || null,
      createdAt: doc.createdAt || null,
    };
  });

  const statusCounts = { Open: 0, Resolved: 0, Dismissed: 0 };
  for (const row of statusRows) if (row._id in statusCounts) statusCounts[row._id] = row.count;

  return ok(res, data, 200, { pagination: paginationMeta(total, q.page, q.limit), statusCounts });
});

app.patch('/api/admin/reports/:id', formLimiter, requireAuth, requireRole(ROLES.ADMIN), async (req, res) => {
  const { id } = parse(idParamSchema, req.params);
  const body = parse(reportUpdateSchema, req.body);
  const now = new Date();
  const updated = await reportsCol.findOneAndUpdate(
    { _id: new ObjectId(id) },
    {
      $set: {
        status: body.status,
        adminNote: body.adminNote,
        resolvedBy: req.user.id,
        resolvedAt: now,
        updatedAt: now,
      },
    },
    { returnDocument: 'after' },
  );
  if (!updated) throw new ApiError(404, 'Report not found.');

  await notify({
    userId: updated.reportedBy,
    type: 'report_reviewed',
    title: `Issue report ${body.status.toLowerCase()}`,
    message: `Your report on booking ${updated.bookingCode || ''} was marked ${body.status}. Admin note: ${body.adminNote}`,
    link: updated.reporterRole === ROLES.MANAGER ? '/dashboard/manager/bookings' : `/dashboard/customer/bookings/${safeId(updated.bookingId)}`,
  });

  return ok(res, {
    id: safeId(updated._id),
    bookingId: safeId(updated.bookingId),
    status: updated.status,
    adminNote: updated.adminNote,
    resolvedBy: updated.resolvedBy,
    resolvedAt: updated.resolvedAt,
  });
});

/* ============================================================================
 * 20. INDEXES, SEEDING, 404/ERROR HANDLERS & SERVER STARTUP
 * ========================================================================== */

async function ensureIndexes() {
  await Promise.all([
    managers.createIndex({ userId: 1 }, { unique: true, name: 'managers_userId_unique' }),
    managers.createIndex({ status: 1 }, { name: 'managers_status_idx' }),

    categories.createIndex({ slug: 1 }, { unique: true, name: 'categories_slug_unique' }),
    categories.createIndex({ isActive: 1, order: 1 }, { name: 'categories_active_order_idx' }),

    packagesCol.createIndex({ managerId: 1, isDeleted: 1 }, { name: 'packages_manager_deleted_idx' }),
    packagesCol.createIndex({ categoryId: 1 }, { name: 'packages_category_idx' }),
    packagesCol.createIndex(
      { isPublished: 1, isDeleted: 1, categoryId: 1, pricePerPerson: 1 },
      { name: 'packages_catalogue_filter_idx' },
    ),
    packagesCol.createIndex({ pricePerPerson: 1 }, { name: 'packages_price_idx' }),
    packagesCol.createIndex({ createdAt: -1 }, { name: 'packages_createdAt_idx' }),

    bookingsCol.createIndex({ bookingCode: 1 }, { unique: true, name: 'bookings_code_unique' }),
    bookingsCol.createIndex({ customerId: 1, createdAt: -1 }, { name: 'bookings_customer_created_idx' }),
    bookingsCol.createIndex({ managerId: 1, status: 1, eventDate: 1 }, { name: 'bookings_manager_status_date_idx' }),
    bookingsCol.createIndex({ status: 1, paymentStatus: 1 }, { name: 'bookings_status_payment_idx' }),
    bookingsCol.createIndex({ packageId: 1 }, { name: 'bookings_package_idx' }),
    bookingsCol.createIndex({ eventDate: 1 }, { name: 'bookings_eventDate_idx' }),
    bookingsCol.createIndex({ createdAt: -1 }, { name: 'bookings_createdAt_idx' }),

    transactionsCol.createIndex({ transactionId: 1 }, { unique: true, name: 'transactions_txnId_unique' }),
    transactionsCol.createIndex(
      { activeKey: 1 },
      { unique: true, sparse: true, name: 'transactions_active_payment_unique' },
    ),
    transactionsCol.createIndex({ bookingId: 1, createdAt: -1 }, { name: 'transactions_booking_idx' }),
    transactionsCol.createIndex({ managerId: 1, status: 1 }, { name: 'transactions_manager_status_idx' }),
    transactionsCol.createIndex({ customerId: 1, status: 1 }, { name: 'transactions_customer_status_idx' }),
    transactionsCol.createIndex({ status: 1, paidAt: -1 }, { name: 'transactions_status_paidAt_idx' }),
    transactionsCol.createIndex({ createdAt: -1 }, { name: 'transactions_createdAt_idx' }),

    reviewsCol.createIndex({ bookingId: 1 }, { unique: true, name: 'reviews_booking_unique' }),
    reviewsCol.createIndex({ packageId: 1, createdAt: -1 }, { name: 'reviews_package_idx' }),
    reviewsCol.createIndex({ managerId: 1, createdAt: -1 }, { name: 'reviews_manager_idx' }),

    wishlistsCol.createIndex({ userId: 1, packageId: 1 }, { unique: true, name: 'wishlists_user_package_unique' }),

    notificationsCol.createIndex({ userId: 1, read: 1, createdAt: -1 }, { name: 'notifications_user_read_idx' }),

    applicationsCol.createIndex({ applicantId: 1, createdAt: -1 }, { name: 'applications_applicant_idx' }),
    applicationsCol.createIndex({ status: 1, createdAt: -1 }, { name: 'applications_status_idx' }),

    reportsCol.createIndex({ bookingId: 1, status: 1 }, { name: 'reports_booking_status_idx' }),
    reportsCol.createIndex({ reportedBy: 1, status: 1 }, { name: 'reports_reporter_status_idx' }),
    reportsCol.createIndex({ status: 1, createdAt: -1 }, { name: 'reports_status_created_idx' }),

    contactMessagesCol.createIndex({ status: 1, createdAt: -1 }, { name: 'contact_status_created_idx' }),
    contactMessagesCol.createIndex({ email: 1, createdAt: -1 }, { name: 'contact_email_created_idx' }),

    newsletterSubscribersCol.createIndex({ email: 1 }, { unique: true, name: 'newsletter_email_unique' }),
    newsletterSubscribersCol.createIndex({ status: 1, createdAt: -1 }, { name: 'newsletter_status_created_idx' }),
  ]);
}

const DEFAULT_CATEGORIES = [
  {
    name: 'Wedding Catering',
    slug: 'wedding-catering',
    description: 'Elegant full-course wedding menus, live counters and guest-ready catering teams for your big day.',
    icon: '💍',
    order: 1,
  },
  {
    name: 'Corporate Catering',
    slug: 'corporate-catering',
    description: 'Professional office lunches, conferences, seminars and corporate event catering with reliable timing.',
    icon: '🏢',
    order: 2,
  },
  {
    name: 'Birthday Catering',
    slug: 'birthday-catering',
    description: 'Fun and flavorful birthday party menus with snacks, main courses, desserts and beverages.',
    icon: '🎂',
    order: 3,
  },
  {
    name: 'Outdoor Catering',
    slug: 'outdoor-catering',
    description: 'Freshly prepared outdoor event catering for picnics, open-air celebrations and community gatherings.',
    icon: '🌿',
    order: 4,
  },
  {
    name: 'Family Event Catering',
    slug: 'family-event-catering',
    description: 'Homely, generous catering packages for family gatherings, anniversaries, reunions and religious festivals.',
    icon: '👨‍👩‍👧',
    order: 5,
  },
];

async function seedDefaultCategories() {
  const now = new Date();
  for (const category of DEFAULT_CATEGORIES) {
    await categories.updateOne(
      { slug: category.slug },
      {
        $setOnInsert: {
          ...category,
          image: '',
          isActive: true,
          createdAt: now,
          updatedAt: now,
        },
      },
      { upsert: true },
    );
  }
}

async function seedAdminAccount() {
  if (!ADMIN_EMAIL && !ADMIN_PASSWORD) {
    console.warn('[seed] ADMIN_EMAIL / ADMIN_PASSWORD are not configured. Skipping admin seed.');
    return;
  }
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
    console.warn('[seed] Both ADMIN_EMAIL and ADMIN_PASSWORD are required to seed the admin account. Skipping.');
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(ADMIN_EMAIL)) {
    console.warn('[seed] ADMIN_EMAIL is not a valid email address. Skipping admin seed.');
    return;
  }
  if (!isStrongPassword(ADMIN_PASSWORD)) {
    console.warn('[seed] ADMIN_PASSWORD does not meet the password policy. Skipping admin seed.');
    return;
  }

  try {
    const existing = await users.findOne({ email: ADMIN_EMAIL });
    if (existing) {
      if ((existing.role || ROLES.CUSTOMER) === ROLES.ADMIN) {
        console.log(`[seed] Admin account ready: ${ADMIN_EMAIL}`);
      } else {
        console.warn(
          `[seed] An account already exists for ${ADMIN_EMAIL} with role "${existing.role || ROLES.CUSTOMER}". It was NOT auto-promoted for security; promote it from the admin dashboard or use a different ADMIN_EMAIL.`,
        );
      }
      return;
    }

    const result = await auth.api.signUpEmail({
      body: { name: ADMIN_NAME, email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
    });
    const userId = result?.user?.id;
    if (!userId) throw new Error('BetterAuth did not return a user id.');

    await users.updateOne(
      { _id: userId },
      { $set: { role: ROLES.ADMIN, emailVerified: true, updatedAt: new Date() } },
    );
    // Remove the session created by server-side signup; the admin will log in normally.
    await sessions.deleteMany({ userId });
    console.log(`[seed] Admin account created: ${ADMIN_EMAIL}`);
  } catch (error) {
    console.error('[seed] Could not create the admin account:', error?.body?.message || error?.message || error);
  }
}

// 404 for every unmatched route (API friendly JSON, never an HTML stack trace).
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Route not found: ${req.method} ${req.originalUrl}`,
    requestId: req.id,
  });
});

// Central error handler. Internal details and stack traces never reach clients in production.
// eslint-disable-next-line no-unused-vars
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);

  if (error instanceof ApiError) {
    const payload = { success: false, message: error.message, requestId: req.id };
    if (error.errors) payload.errors = error.errors;
    return res.status(error.status).json(payload);
  }

  if (error?.type === 'entity.parse.failed' || (error instanceof SyntaxError && error?.status === 400 && 'body' in error)) {
    return res.status(400).json({ success: false, message: 'Invalid JSON body.', requestId: req.id });
  }
  if (error?.type === 'entity.too.large' || error?.status === 413) {
    return res.status(413).json({ success: false, message: 'Request body is too large.', requestId: req.id });
  }
  if (error instanceof multer.MulterError) {
    const message =
      error.code === 'LIMIT_FILE_SIZE'
        ? 'Image is too large. Maximum allowed size is 5 MB.'
        : `Image upload error: ${error.message}`;
    return res.status(400).json({ success: false, message, requestId: req.id });
  }
  if (error?.code === 11000) {
    const fields = Object.keys(error.keyPattern || error.keyValue || {});
    let message = 'A record with these details already exists.';
    if (fields.includes('activeKey')) message = 'A payment for this booking is already in progress or completed.';
    else if (fields.includes('bookingCode')) message = 'A booking with this code already exists. Please retry.';
    else if (fields.includes('slug') || fields.includes('name')) message = 'A record with this name already exists.';
    else if (fields.includes('email')) message = 'An account with this email already exists.';
    else if (fields.includes('bookingId')) message = 'This record already exists.';
    else if (fields.length) message = `A record with this ${fields[0]} already exists.`;
    return res.status(409).json({ success: false, message, requestId: req.id });
  }
  if (error?.name === 'BSONError' || error?.name === 'BSONTypeError') {
    return res.status(400).json({ success: false, message: 'Invalid identifier supplied.', requestId: req.id });
  }
  if (error?.code === 121) {
    return res.status(400).json({ success: false, message: 'Invalid data supplied.', requestId: req.id });
  }

  console.error(`[error] ${req.method} ${req.originalUrl} (requestId=${req.id}):`, error);
  const isProd = IS_PRODUCTION;
  return res.status(500).json({
    success: false,
    message: isProd
      ? 'Something went wrong on the server. Please try again later.'
      : `Internal server error: ${error?.message || 'unknown error'}`,
    requestId: req.id,
  });
});

let httpServer = null;

try {
  await ensureIndexes();
  await seedDefaultCategories();
  await seedAdminAccount();
} catch (error) {
  console.error('[startup] Initialization failed:', error.message);
  await mongoClient.close().catch(() => {});
  process.exit(1);
}

httpServer = app.listen(PORT, () => {
  console.log('------------------------------------------------------------');
  console.log(`[startup] CaterPro API is listening on port ${PORT}`);
  console.log(`[startup] Environment: ${NODE_ENV}`);
  console.log(`[startup] Public API URL: ${SERVER_URL}`);
  console.log(`[startup] Auth issuer / JWKS origin: ${AUTH_ISSUER_URL}`);
  console.log(`[startup] Allowed client origins: ${[...CLIENT_ORIGINS].join(', ')}`);
  console.log(`[startup] Auth: BetterAuth + JWT (${JWT_EXPIRATION}) | Google OAuth: ${GOOGLE_ENABLED ? 'enabled' : 'disabled'}`);
  console.log(
    `[startup] Payment gateway: ${PAYMENT_CONFIGURED ? (SSL_SANDBOX ? 'SSLCommerz sandbox' : 'SSLCommerz LIVE') : 'not configured'}`,
  );
  console.log(`[startup] AI assistant: ${GEMINI_API_KEY ? `Gemini (${GEMINI_MODEL})` : 'not configured'}`);
  console.log(
    `[startup] Image uploads: ${CLOUDINARY_ENABLED ? 'Cloudinary' : 'local disk fallback (configure Cloudinary for durable production uploads)'}`,
  );
  console.log(`[startup] Email notifications: ${SMTP_ENABLED ? 'SMTP enabled' : 'disabled'}`);
  console.log('------------------------------------------------------------');
});

httpServer.on('error', (error) => {
  console.error('[startup] HTTP server error:', error.message);
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[shutdown] ${signal} received. Closing HTTP server and MongoDB connection...`);
  const forceTimer = setTimeout(() => {
    console.error('[shutdown] Forced exit after timeout.');
    process.exit(1);
  }, 10000);
  forceTimer.unref();

  httpServer.close(async (error) => {
    if (error) console.error('[shutdown] Error while closing HTTP server:', error.message);
    try {
      await mongoClient.close();
    } catch (closeError) {
      console.error('[shutdown] Error while closing MongoDB connection:', closeError.message);
    }
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (reason) => {
  console.error('[process] Unhandled promise rejection:', reason?.stack || reason);
});
process.on('uncaughtException', (error) => {
  console.error('[process] Uncaught exception:', error);
  shutdown('uncaughtException');
});
