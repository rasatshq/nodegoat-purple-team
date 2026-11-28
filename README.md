# Purple Team Mini Project: Broken Object Level Authorization (IDOR) & Broken Access Control pada OWASP NodeGoat

* **Nama:** Rashad Shaquille Taofik
* **GitHub:** [@rasatshq](https://github.com/rasatshq)
* **Komunitas:** Google Developer Group on Campus (GDGoC) Widyatama University — Cyber Security Study Jam (Pertemuan 3)
* **Target Aplikasi:** OWASP NodeGoat (`http://localhost:4000`)
* **Environment & Tools:** Parrot Security OS, Docker Engine & Docker Compose, Burp Suite Community Edition v2025.11.6, Firefox, VSCodium

---

## Ringkasan Temuan

| No | Jenis Kerentanan | Endpoint Terdampak | Lokasi File Kode Sumber | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Broken Object Level Authorization (BOLA / Horizontal & Vertical IDOR) | `GET /allocations/:userId` | `app/routes/allocations.js` | Patched (`403 Forbidden`) |
| 2 | Broken Access Control (Vertical Privilege Escalation) | `GET /benefits`, `POST /benefits` | `app/routes/benefits.js` | Patched (`403 Forbidden`) |

---

## Temuan 1: Insecure Direct Object Reference (IDOR) pada Data Alokasi Aset

### Deskripsi & Dampak
Endpoint `GET /allocations/:userId` menerima parameter `userId` langsung dari path URL tanpa memvalidasi kecocokannya dengan ID pengguna yang tersimpan di sesi server (`req.session.userId`). Pengguna biasa (`user1` dengan `userId = 2`) dapat mengakses rincian alokasi investasi milik pengguna lain maupun administrator (`admin` dengan `userId = 1`).

### Langkah Reproduksi (Before Patching)
1. Login ke aplikasi menggunakan akun pengguna biasa (`user1` / `User1_123`).
2. Akses menu **Allocations** (`GET /allocations/2`), tangkap HTTP request menggunakan **Burp Suite Proxy**, lalu kirim ke **Burp Repeater**.
3. Ubah parameter path URL dari `/allocations/2` menjadi `/allocations/1` dan kirim ulang request:
   ```http
   GET /allocations/1 HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_USER1>
   ```
4. Server merespons **`200 OK`** dan menampilkan halaman **Asset Allocations for Node Goat Admin** (`Domestic Stocks: 23%`, `Funds: 36%`, `Bonds: 41%`).

![Bukti Eksploitasi IDOR Before Patching](screenshots/01-idor-before-patching.png)

### Remediasi Kode (`app/routes/allocations.js`)
Menambahkan validasi kepemilikan objek di sisi server dengan membandingkan `req.session.userId` terhadap `req.params.userId` sebelum memanggil `allocationsDAO.getByUserId`:

```javascript
this.displayAllocations = (req, res, next) => {
    const { userId } = req.params;

    // Validasi kepemilikan objek di sisi server (Anti-IDOR)
    if (String(req.session.userId) !== String(userId)) {
        return res.status(403).send("403 Forbidden: Anda tidak berhak mengakses data pengguna lain.");
    }

    allocationsDAO.getByUserId(userId, (err, docs) => {
        if (err) return next(err);
        return res.render("allocations", {
            userId,
            environmentalScripts
        });
    });
};
```

### Verifikasi Perbaikan & Uji Regresi (After Patching)
* Payload eksploitasi `GET /allocations/1` menggunakan sesi `user1` kini diblokir server dengan status **`HTTP/1.1 403 Forbidden`**.
* Akses ke objek milik sendiri (`GET /allocations/2`) tetap merespons **`HTTP/1.1 200 OK`**.

![Bukti Verifikasi IDOR After Patching](screenshots/02-idor-after-patching.png)

![Bukti Uji Regresi Akses Sah](screenshots/05-regression-valid-user.png)

---

## Temuan 2: Broken Access Control (Vertical Privilege Escalation) pada Halaman Benefits

### Deskripsi & Dampak
Menu **Benefits** hanya disembunyikan di sisi antarmuka pengguna (UI) bagi non-admin, namun handler `GET /benefits` dan `POST /benefits` di sisi server tidak memverifikasi atribut peran `req.session.isAdmin`. Pengguna biasa yang mengakses path `/benefits` secara langsung dapat membuka dan memodifikasi jadwal *Benefits Start Date* seluruh karyawan.

### Langkah Reproduksi (Before Patching)
1. Pastikan login menggunakan sesi akun non-admin (`user1`).
2. Kirim request langsung ke endpoint `/benefits` melalui **Burp Repeater**:
   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_USER1>
   ```
3. Server merespons **`200 OK`** dan menampilkan tabel manajemen **Benefits Start Date** milik administrator.

![Bukti Eksploitasi Benefits Before Patching](screenshots/03-benefits-before-patching.png)

### Remediasi Kode (`app/routes/benefits.js`)
Menambahkan pengecekan hak akses administrator (`req.session.isAdmin`) di sisi server pada awal fungsi `this.displayBenefits` dan `this.updateBenefits`:

```javascript
this.displayBenefits = (req, res, next) => {
    if (!req.session.isAdmin) {
        return res.status(403).send("403 Forbidden: Akses khusus Administrator.");
    }

    benefitsDAO.getAllNonAdminUsers((err, users) => {
        // ...logika pengambilan data tetap berjalan untuk admin
    });
};

this.updateBenefits = (req, res, next) => {
    if (!req.session.isAdmin) {
        return res.status(403).send("403 Forbidden: Akses khusus Administrator.");
    }

    const { userId, benefitStartDate } = req.body;
    // ...logika pembaruan data tetap berjalan untuk admin
};
```

### Verifikasi Perbaikan (After Patching)
Setelah container di-rebuild (`docker compose up -d --build`) dan request `GET /benefits` dikirim ulang menggunakan sesi `user1`, server memblokir permintaan dengan respons **`HTTP/1.1 403 Forbidden`**.

![Bukti Verifikasi Benefits After Patching](screenshots/04-benefits-after-patching.png)