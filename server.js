const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg'); // Library untuk PostgreSQL
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// ==========================================
// KONEKSI KE DATABASE SUPABASE (POSTGRESQL)
// ==========================================
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false } // Wajib untuk Cloud Database seperti Supabase
});

// Fungsi untuk membuat tabel users otomatis saat server dinyalakan
const createTable = async () => {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                nama VARCHAR(100) NOT NULL,
                email VARCHAR(100) UNIQUE NOT NULL,
                password VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
        console.log("✅ Tabel 'users' siap digunakan!");
    } catch (err) {
        console.error("❌ Gagal membuat tabel:", err.message);
    }
};
createTable();

// ==========================================
// ENDPOINT REGISTER
// ==========================================
app.post('/api/register', async (req, res) => {
    try {
        const { nama, email, password } = req.body;

        // Cek apakah email sudah ada di database
        const userCheck = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (userCheck.rows.length > 0) {
            return res.status(400).json({ message: "Email sudah terdaftar" });
        }

        // Enkripsi password
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        // Simpan ke database
        const newUser = await pool.query(
            'INSERT INTO users (nama, email, password) VALUES ($1, $2, $3) RETURNING id, nama, email',
            [nama, email, hashedPassword]
        );

        res.status(201).json({ 
            message: "Registrasi berhasil", 
            user: newUser.rows[0] 
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: "Terjadi kesalahan server" });
    }
});

// ==========================================
// ENDPOINT LOGIN
// ==========================================
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // Cari user berdasarkan email
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length === 0) {
            return res.status(404).json({ message: "Email tidak ditemukan" });
        }

        const user = result.rows[0];

        // Cek password
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: "Password salah" });
        }

        // Buat JWT
        const accessToken = jwt.sign(
            { id: user.id, email: user.email }, 
            process.env.ACCESS_TOKEN_SECRET, 
            { expiresIn: '15m' }
        );

        const refreshToken = jwt.sign(
            { id: user.id, email: user.email }, 
            process.env.REFRESH_TOKEN_SECRET, 
            { expiresIn: '7d' }
        );

        // Kirim respons
        res.json({
            message: "Login berhasil",
            access_token: accessToken,
            refresh_token: refreshToken,
            user: {
                id: user.id,
                nama: user.nama,
                email: user.email
            }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: "Terjadi kesalahan server" });
    }
});

// Jalankan Server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`🚀 Server MahkotaSalon berjalan di http://localhost:${PORT}`);
});