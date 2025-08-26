// routes/authRoutes.js
const express = require("express");
const router = express.Router();
const { register, login, logout, getProfile, forgotPassword, resetPassword, verifyEmail, resendVerificationEmail } = require("../controllers/authController");
const protect = require("../middlewares/authMiddleware");
const authorize = require("../middlewares/roleMiddleware");

// Public routes
router.post("/register", register);
router.post("/login", login);
router.post("/forgot-password", forgotPassword);
router.put("/reset-password/:token", resetPassword);

// Protected route
router.get("/profile", protect, getProfile);
router.post("/logout", protect, logout);
router.get("/admin/users", protect, authorize("admin"), async (req, res) => {
  try {
    const users = await require("../models/User").find().select("-password");
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: "Server error", error: err.message });
  }
});

// Email verification
router.get("/verify-email/:token", verifyEmail);
router.post("/resend-verification", resendVerificationEmail);

module.exports = router;
