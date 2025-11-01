// ======================
// 📁 src/controllers/auth.js
// ======================

import passport from "passport";
import { pool } from "../db.js";

// ======================
// 🧠 KIỂM TRA TRẠNG THÁI ĐĂNG NHẬP
// ======================
export async function getLoginStatus(req, res) {
  try {
    if (!req.user)
      return res.status(401).json({ ok: false, message: "Chưa đăng nhập" });

    const [rows] = await pool.query("SELECT * FROM users WHERE id = ?", [
      req.user.id,
    ]);

    if (!rows.length)
      return res
        .status(404)
        .json({ ok: false, message: "Không tìm thấy thông tin user" });

    const user = rows[0];
    return res.json({
      ok: true,
      message: "Đang đăng nhập",
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.roles,
        auth_provider: user.auth_provider,
      },
    });
  } catch (err) {
    console.error("Lỗi kiểm tra trạng thái đăng nhập:", err);
    res
      .status(500)
      .json({ ok: false, message: "Lỗi máy chủ khi kiểm tra đăng nhập" });
  }
}

// ======================
// 🔐 ĐĂNG NHẬP BẰNG GOOGLE (callback từ Passport)
// ======================
export const googleLogin = passport.authenticate("google", {
  scope: ["profile", "email"],
  prompt: "select_account",
});

// ======================
// 🔁 CALLBACK SAU KHI GOOGLE XÁC THỰC
// ======================
export const googleCallback = [
  passport.authenticate("google", { failureRedirect: "/login/failed" }),
  (req, res) => {
    const user = req.user;
    if (!user)
      return res.status(401).json({ ok: false, error: "Không tìm thấy thông tin user" });

    return res.status(200).json({
      ok: true,
      message: "Đăng nhập Google thành công!",
      email: user.email,
      name: user.username || user.name,
    });
  },
];

// ======================
// 🚪 ĐĂNG XUẤT
// ======================
export function logout(req, res, next) {
  req.logout((err) => {
    if (err) return next(err);
    res.json({ ok: true, message: "Đăng xuất thành công" });
  });
}

// ======================
// ❌ ĐĂNG NHẬP THẤT BẠI (cho redirect từ passport)
// ======================
export function loginFailed(req, res) {
  res.status(401).json({
    ok: false,
    message: "Đăng nhập thất bại",
  });
}
