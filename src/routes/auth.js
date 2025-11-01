import express from "express";
import passport from "../utils/passport.js";
import {
  register,
  login,
  requestRegisterOTP,
  verifyRegisterOTP,
  requestResetOTP,
  verifyResetOTP,
} from "../controllers/authController.js";

const router = express.Router();

// ======================
// 🔐 GOOGLE OAUTH2 LOGIN
// ======================
router.get(
  "/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
    prompt: "select_account",
  })
);

router.get(
  "/google/callback",
  passport.authenticate("google", { failureRedirect: "/login/failed" }),
  (req, res) => {
    const user = req.user;
    if (!user)
      return res.status(401).json({ ok: false, error: "Không tìm thấy thông tin user" });

    res.status(200).json({
      ok: true,
      message: "Đăng nhập Google thành công!",
      email: user.email,
      name: user.name,
    });
  }
);

// ======================
// ✳️ ĐĂNG KÝ USER
// ======================
router.post("/register", register);

// ======================
// 🔹 ĐĂNG NHẬP THƯỜNG
// ======================
router.post("/login", login);

// ======================
// ✉️ OTP (ĐĂNG KÝ / QUÊN MẬT KHẨU)
// ======================
router.post("/otp/register/request", requestRegisterOTP);
router.post("/otp/register/verify", verifyRegisterOTP);
router.post("/otp/reset/request", requestResetOTP);
router.post("/otp/reset/verify", verifyResetOTP);

export default router;
