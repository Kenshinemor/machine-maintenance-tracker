from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_from_directory
)

import mysql.connector
import os
import secrets

from datetime import datetime, timedelta
from functools import wraps

from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)

from werkzeug.utils import secure_filename

from flask_mail import Mail, Message
from dotenv import load_dotenv


# ==========================================================
# LOAD ENVIRONMENT
# ==========================================================

load_dotenv()


# ==========================================================
# FLASK APPLICATION
# ==========================================================

app = Flask(__name__)


# ==========================================================
# SECRET KEY PHOTO UPLOAD FOLDER
# ==========================================================
app.secret_key = os.getenv(
    "SECRET_KEY",
    "machine-maintenance-tracker-secret"
)

PROFILE_UPLOAD_FOLDER = os.path.join(
    app.root_path,
    "uploads",
    "profile_photos"
)

os.makedirs(PROFILE_UPLOAD_FOLDER, exist_ok=True)

ALLOWED_PROFILE_EXTENSIONS = {
    "jpg",
    "jpeg",
    "png"
}

# ==========================================================
# EMAIL CONFIGURATION
# ==========================================================

app.config["MAIL_SERVER"] = "smtp.gmail.com"
app.config["MAIL_PORT"] = 587
app.config["MAIL_USE_TLS"] = True
app.config["MAIL_USERNAME"] = os.getenv("MAIL_USERNAME")
app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD")

mail = Mail(app)


# ==========================================================
# UPLOAD CONFIGURATION
# ==========================================================

app.config["DAMAGE_UPLOAD_FOLDER"] = "uploads/damage_reports"
app.config["REPAIR_UPLOAD_FOLDER"] = "uploads/repair_reports"

app.config["MAX_CONTENT_LENGTH"] = 55 * 1024 * 1024


ALLOWED_PHOTO_EXTENSIONS = {
    "jpg",
    "jpeg",
    "png"
}

ALLOWED_VIDEO_EXTENSIONS = {
    "mp4",
    "mov",
    "avi"
}


# ==========================================================
# ROLE LIST
# ==========================================================

ALL_ROLES = [
    "Admin",
    "SPV",
    "Kepala Teknisi",
    "Teknisi",
    "Operator",
    "Kepala Departemen"
]


# ==========================================================
# FILE VALIDATION
# ==========================================================

def allowed_file(filename, allowed_extensions):

    return (
        filename
        and "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in allowed_extensions
    )


# ==========================================================
# DATABASE CONNECTION
# ==========================================================

def get_db_connection():

    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="maintenance_tracker"
    )


# ==========================================================
# ROLE DECORATOR
# ==========================================================

def role_required(roles):

    def decorator(f):

        @wraps(f)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:

                return redirect(
                    url_for("login")
                )

            if session.get("role") not in roles:

                return "Akses Ditolak", 403

            return f(*args, **kwargs)

        return wrapper

    return decorator



# ==========================================================
# PHOTO UPLOAD VALIDATION
# ==========================================================
def allowed_profile_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_PROFILE_EXTENSIONS
    )

# ==========================================================
# HOME
# ==========================================================

@app.route("/")
def index():

    if "user_id" in session:

        return redirect(
            url_for("dashboard")
        )

    return redirect(
        url_for("login")
    )


# ==========================================================
# LOGIN
# ==========================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:

            cursor.execute(
                """
                SELECT *
                FROM users
                WHERE username = %s
                """,
                (username,)
            )

            user = cursor.fetchone()

        finally:

            cursor.close()
            conn.close()

        if user and check_password_hash(
            user["password"],
            password
        ):

            if user["status"] == "pending":

                flash(
                    "Akun kamu masih menunggu persetujuan Admin.",
                    "warning"
                )

                return redirect(
                    url_for("login")
                )

            if user["status"] == "rejected":

                flash(
                    "Pendaftaran akun kamu ditolak oleh Admin.",
                    "danger"
                )

                return redirect(
                    url_for("login")
                )

            if user["status"] == "inactive":

                flash(
                    "Akun kamu sedang dinonaktifkan oleh Admin.",
                    "danger"
                )

                return redirect(
                    url_for("login")
                )

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]

            return redirect(
                url_for("dashboard")
            )

        flash(
            "Username atau password salah!",
            "danger"
        )

    return render_template(
        "login.html"
    )




# ==========================================================
# FORGOT PASSWORD
# ==========================================================

@app.route(
    "/forgot-password",
    methods=["GET", "POST"]
)
def forgot_password():

    if request.method == "POST":

        email = request.form["email"].strip()

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:

            cursor.execute(
                """
                DELETE FROM password_resets
                WHERE expires_at < NOW()
                   OR used = TRUE
                """
            )

            cursor.execute(
                """
                SELECT
                    id,
                    email
                FROM users
                WHERE email = %s
                """,
                (email,)
            )

            user = cursor.fetchone()

            if user:

                cursor.execute(
                    """
                    UPDATE password_resets
                    SET used = TRUE
                    WHERE user_id = %s
                      AND used = FALSE
                    """,
                    (user["id"],)
                )

                token = secrets.token_urlsafe(32)

                expires_at = (
                    datetime.now()
                    + timedelta(minutes=30)
                )

                cursor.execute(
                    """
                    INSERT INTO password_resets
                    (
                        user_id,
                        token,
                        expires_at
                    )
                    VALUES (%s, %s, %s)
                    """,
                    (
                        user["id"],
                        token,
                        expires_at
                    )
                )

                conn.commit()

                reset_link = url_for(
                    "reset_password",
                    token=token,
                    _external=True
                )

                msg = Message(
                    subject="Reset Password - Machine Maintenance Tracker",
                    sender=app.config["MAIL_USERNAME"],
                    recipients=[user["email"]]
                )

                msg.body = f"""
Halo,

Kami menerima permintaan untuk mengatur ulang password
Machine Maintenance Tracker kamu.

Silakan gunakan link berikut:

{reset_link}

Link ini berlaku selama 30 menit.

Jika kamu tidak meminta reset password,
abaikan email ini.

Salam,
Machine Maintenance Tracker
"""

                msg.html = f"""
<html>
<body style="
    font-family: Arial, sans-serif;
    background:#f4f6f9;
    padding:40px;
">

<div style="
    max-width:520px;
    margin:auto;
    background:white;
    border-radius:12px;
    overflow:hidden;
">

<div style="
    background:#0d6efd;
    color:white;
    padding:30px;
    text-align:center;
">

<h2>🔐 Machine Maintenance Tracker</h2>

</div>

<div style="padding:30px;">

<h2>Reset Password</h2>

<p>
Kami menerima permintaan untuk mengatur ulang
password akun kamu.
</p>

<p>
Klik tombol berikut untuk membuat password baru:
</p>

<div style="text-align:center;margin:30px 0;">

<a href="{reset_link}"
style="
background:#0d6efd;
color:white;
padding:13px 28px;
text-decoration:none;
border-radius:7px;
font-weight:bold;
">
Reset Password
</a>

</div>

<div style="
background:#fff3cd;
padding:15px;
border-radius:7px;
">

⚠️ Link ini hanya berlaku selama
<strong>30 menit</strong>.

</div>

<p style="color:#777;margin-top:25px;">
Jika kamu tidak meminta reset password,
abaikan email ini.
</p>

</div>

</div>

</body>
</html>
"""

                mail.send(msg)

            flash(
                "Jika email tersebut terdaftar, instruksi reset password akan dikirim.",
                "info"
            )

        except Exception as err:

            conn.rollback()

            print(
                "Forgot password error:",
                err
            )

            flash(
                "Terjadi kesalahan. Silakan coba lagi.",
                "danger"
            )

        finally:

            cursor.close()
            conn.close()

        return redirect(
            url_for("forgot_password")
        )

    return render_template(
        "forgot_password.html"
    )


# ==========================================================
# RESET PASSWORD
# ==========================================================

@app.route(
    "/reset-password/<token>",
    methods=["GET", "POST"]
)
def reset_password(token):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                user_id,
                token,
                expires_at,
                used
            FROM password_resets
            WHERE token = %s
              AND used = FALSE
              AND expires_at > NOW()
            """,
            (token,)
        )

        reset_data = cursor.fetchone()

        if not reset_data:

            flash(
                "Link reset password tidak valid atau sudah kedaluwarsa.",
                "danger"
            )

            return redirect(
                url_for("login")
            )

        if request.method == "POST":

            password = request.form["password"]
            confirm_password = request.form["confirm_password"]

            if password != confirm_password:

                flash(
                    "Password dan konfirmasi password tidak sama.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "reset_password",
                        token=token
                    )
                )

            if len(password) < 8:

                flash(
                    "Password minimal 8 karakter.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "reset_password",
                        token=token
                    )
                )

            hashed_password = generate_password_hash(
                password
            )

            cursor.execute(
                """
                UPDATE users
                SET password = %s
                WHERE id = %s
                """,
                (
                    hashed_password,
                    reset_data["user_id"]
                )
            )

            cursor.execute(
                """
                UPDATE password_resets
                SET used = TRUE
                WHERE user_id = %s
                """,
                (reset_data["user_id"],)
            )

            conn.commit()

            flash(
                "Password berhasil diubah. Silakan login.",
                "success"
            )

            return redirect(
                url_for("login")
            )

        return render_template(
            "reset_password.html",
            token=token
        )

    except Exception as err:

        conn.rollback()

        print(
            "Reset password error:",
            err
        )

        flash(
            "Terjadi kesalahan. Silakan coba lagi.",
            "danger"
        )

        return redirect(
            url_for("forgot_password")
        )

    finally:

        cursor.close()
        conn.close()


# ==========================================================
# REGISTER
# ==========================================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if request.method == "POST":

        full_name = request.form["full_name"].strip()
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]

        photo = request.files.get("profile_photo")

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        photo_path = None
        photo_full_path = None

        try:

            # ==========================================
            # CEK USERNAME / EMAIL
            # ==========================================

            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    email
                FROM users
                WHERE username = %s
                   OR email = %s
                """,
                (
                    username,
                    email
                )
            )

            existing_user = cursor.fetchone()

            if existing_user:

                flash(
                    "Username atau email sudah digunakan.",
                    "danger"
                )

                return redirect(
                    url_for("register")
                )


            # ==========================================
            # VALIDASI PASSWORD
            # ==========================================

            if len(password) < 8:

                flash(
                    "Password minimal 8 karakter.",
                    "warning"
                )

                return redirect(
                    url_for("register")
                )


            # ==========================================
            # FOTO PROFIL
            # ==========================================

            if photo and photo.filename:

                if not allowed_profile_file(
                    photo.filename
                ):

                    flash(
                        "Format foto tidak diperbolehkan. "
                        "Gunakan JPG, JPEG, atau PNG.",
                        "danger"
                    )

                    return redirect(
                        url_for("register")
                    )


                extension = (
                    photo.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )


                filename = (
                    f"pending_"
                    f"{secrets.token_hex(8)}."
                    f"{extension}"
                )


                photo_full_path = os.path.join(
                    PROFILE_UPLOAD_FOLDER,
                    filename
                )


                photo.save(
                    photo_full_path
                )


                photo_path = (
                    f"uploads/profile_photos/{filename}"
                )


            # ==========================================
            # HASH PASSWORD
            # ==========================================

            hashed_password = generate_password_hash(
                password
            )


            # ==========================================
            # INSERT USER
            # ==========================================

            cursor.execute(
                """
                INSERT INTO users
                (
                    work_id,
                    profile_photo,
                    full_name,
                    username,
                    email,
                    password,
                    role,
                    status
                )
                VALUES
                (
                    NULL,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    NULL,
                    'pending'
                )
                """,
                (
                    photo_path,
                    full_name,
                    username,
                    email,
                    hashed_password
                )
            )


            # ==========================================
            # AMBIL ID USER YANG BARU DIBUAT
            # ==========================================

            user_id = cursor.lastrowid


            # ==========================================
            # BUAT WORK ID OTOMATIS
            # ==========================================

            work_id = f"EMP-{user_id:04d}"


            cursor.execute(
                """
                UPDATE users
                SET work_id = %s
                WHERE id = %s
                """,
                (
                    work_id,
                    user_id
                )
            )


            # ==========================================
            # COMMIT
            # ==========================================

            conn.commit()


            flash(
                f"Pendaftaran berhasil. "
                f"Work ID kamu adalah {work_id}. "
                f"Tunggu persetujuan Admin.",
                "success"
            )


            return redirect(
                url_for("login")
            )


        except Exception as err:

            conn.rollback()


            # Hapus foto jika database gagal
            if (
                photo_full_path
                and os.path.exists(photo_full_path)
            ):

                try:

                    os.remove(
                        photo_full_path
                    )

                except OSError:

                    pass


            print(
                "Register error:",
                err
            )


            flash(
                f"Gagal melakukan pendaftaran: {err}",
                "danger"
            )


        finally:

            cursor.close()
            conn.close()


    return render_template(
        "register.html"
    )
# ==========================================================
# EDIT USER
# ==========================================================
@app.route(
    "/admin/users/<int:user_id>/edit",
    methods=["GET", "POST"]
)
@role_required(["Admin"])
def edit_user(user_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==========================================
        # AMBIL DATA USER
        # ==========================================

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                work_id,
                username,
                email,
                role,
                status,
                profile_photo
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash(
                "User tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("admin")
            )


        # ==========================================
        # POST
        # ==========================================

        if request.method == "POST":

            full_name = request.form.get(
                "full_name",
                ""
            ).strip()

            email = request.form.get(
                "email",
                ""
            ).strip()

            role = request.form.get(
                "role",
                ""
            ).strip()

            status = request.form.get(
                "status",
                ""
            ).strip()

            photo = request.files.get(
                "profile_photo"
            )


            # ==========================================
            # VALIDASI NAMA & EMAIL
            # ==========================================

            if not full_name or not email:

                flash(
                    "Nama dan email wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "edit_user",
                        user_id=user_id
                    )
                )


            # ==========================================
            # ROLE
            # ==========================================

            allowed_roles = [
                "Admin",
                "SPV",
                "Kepala Teknisi",
                "Teknisi",
                "Operator",
                "Kepala Departemen"
            ]


            # ==========================================
            # STATUS
            # ==========================================

            allowed_status = [
                "approved",
                "inactive"
            ]


            if role not in allowed_roles:

                flash(
                    "Role tidak valid.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "edit_user",
                        user_id=user_id
                    )
                )


            if status not in allowed_status:

                flash(
                    "Status tidak valid.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "edit_user",
                        user_id=user_id
                    )
                )


            # ==========================================
            # SIAPKAN FOTO
            # ==========================================

            new_photo_path = None
            new_photo_full_path = None

            if photo and photo.filename:

                if not allowed_profile_file(
                    photo.filename
                ):

                    flash(
                        "Format foto tidak diperbolehkan. Gunakan JPG, JPEG, atau PNG.",
                        "danger"
                    )

                    return redirect(
                        url_for(
                            "edit_user",
                            user_id=user_id
                        )
                    )


                extension = (
                    photo.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )


                filename = (
                    f"user_{user_id}_"
                    f"{secrets.token_hex(8)}."
                    f"{extension}"
                )


                new_photo_full_path = os.path.join(
                    PROFILE_UPLOAD_FOLDER,
                    filename
                )


                photo.save(
                    new_photo_full_path
                )


                new_photo_path = (
                    f"uploads/profile_photos/{filename}"
                )


            # ==========================================
            # UPDATE DATABASE
            # ==========================================

            if new_photo_path:

                cursor.execute(
                    """
                    UPDATE users
                    SET
                        full_name = %s,
                        email = %s,
                        role = %s,
                        status = %s,
                        profile_photo = %s
                    WHERE id = %s
                    """,
                    (
                        full_name,
                        email,
                        role,
                        status,
                        new_photo_path,
                        user_id
                    )
                )

            else:

                cursor.execute(
                    """
                    UPDATE users
                    SET
                        full_name = %s,
                        email = %s,
                        role = %s,
                        status = %s
                    WHERE id = %s
                    """,
                    (
                        full_name,
                        email,
                        role,
                        status,
                        user_id
                    )
                )


            conn.commit()


            # ==========================================
            # HAPUS FOTO LAMA
            # ==========================================

            if new_photo_path and user.get("profile_photo"):

                old_filename = os.path.basename(
                    user["profile_photo"]
                )

                old_photo_path = os.path.join(
                    PROFILE_UPLOAD_FOLDER,
                    old_filename
                )

                if os.path.exists(old_photo_path):

                    try:
                        os.remove(
                            old_photo_path
                        )

                    except OSError:
                        pass


            flash(
                "Data user dan foto profil berhasil diperbarui.",
                "success"
            )

            return redirect(
                url_for("admin")
            )


    except Exception as err:

        conn.rollback()

        # Hapus foto baru jika database gagal
        if (
            "new_photo_full_path" in locals()
            and new_photo_full_path
            and os.path.exists(new_photo_full_path)
        ):

            try:
                os.remove(
                    new_photo_full_path
                )

            except OSError:
                pass


        print(
            "Edit user error:",
            err
        )

        flash(
            f"Gagal memperbarui user: {err}",
            "danger"
        )


    finally:

        cursor.close()
        conn.close()


    return render_template(
        "edit_user.html",
        user=user
    )  
    
    
# ==========================================
# HAPUS USER
# ==========================================
@app.route(
    "/admin/users/<int:user_id>/delete",
    methods=["POST"]
)
@role_required(["Admin"])
def delete_user(user_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==========================================
        # AMBIL DATA USER
        # ==========================================

        cursor.execute(
            """
            SELECT
                id,
                username,
                full_name,
                profile_photo
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash(
                "User tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("admin")
            )


        # ==========================================
        # CEGAH ADMIN MENGHAPUS DIRI SENDIRI
        # ==========================================

        if user_id == session.get("user_id"):

            flash(
                "Kamu tidak dapat menghapus akun Admin yang sedang digunakan.",
                "warning"
            )

            return redirect(
                url_for("admin")
            )


        # ==========================================
        # HAPUS USER DARI DATABASE
        # ==========================================

        cursor.execute(
            """
            DELETE FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        conn.commit()


        # ==========================================
        # HAPUS FOTO PROFIL DARI FOLDER
        # ==========================================

        if user.get("profile_photo"):

            old_filename = os.path.basename(
                user["profile_photo"]
            )

            old_photo_path = os.path.join(
                PROFILE_UPLOAD_FOLDER,
                old_filename
            )

            if os.path.exists(old_photo_path):

                try:

                    os.remove(
                        old_photo_path
                    )

                except OSError as photo_error:

                    print(
                        "Gagal menghapus foto profil:",
                        photo_error
                    )


        flash(
            f"User {user['full_name']} berhasil dihapus.",
            "success"
        )


    except Exception as err:

        conn.rollback()

        print(
            "Delete user error:",
            err
        )

        flash(
            f"Gagal menghapus user: {err}",
            "danger"
        )


    finally:

        cursor.close()
        conn.close()


    return redirect(
        url_for("admin")
    )
# =========================================================
# PROFILE
# =========================================================

@app.route("/profile")
@role_required(ALL_ROLES)
def profile():

    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            id,
            username,
            full_name,
            email,
            role,
            profile_photo
        FROM users
        WHERE id = %s
    """, (user_id,))

    user = cursor.fetchone()

    cursor.close()
    conn.close()

    if not user:
        flash("Data pengguna tidak ditemukan.", "danger")
        return redirect(url_for("dashboard"))

    return render_template(
        "profile.html",
        user=user
    )


# =========================================================
# PROFILE PHOTO
# =========================================================

@app.route("/uploads/profile_photos/<path:filename>")
@role_required(ALL_ROLES)
def profile_photo(filename):

    return send_from_directory(
        PROFILE_UPLOAD_FOLDER,
        filename
    )


# =========================================================
# UPLOAD PROFILE PHOTO
# =========================================================

@app.route("/profile/upload-photo", methods=["POST"])
@role_required(ALL_ROLES)
def upload_profile_photo():

    user_id = session["user_id"]

    photo = request.files.get("profile_photo")

    if not photo or not photo.filename:
        flash("Silakan pilih foto terlebih dahulu.", "warning")
        return redirect(url_for("profile"))

    if not allowed_profile_file(photo.filename):
        flash(
            "Format foto tidak diperbolehkan. Gunakan JPG, JPEG, atau PNG.",
            "danger"
        )
        return redirect(url_for("profile"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # Ambil foto lama
        cursor.execute("""
            SELECT profile_photo
            FROM users
            WHERE id = %s
        """, (user_id,))

        user = cursor.fetchone()

        old_photo = user["profile_photo"] if user else None


        # Nama file baru
        extension = photo.filename.rsplit(".", 1)[1].lower()

        filename = (
            f"user_{user_id}_"
            f"{secrets.token_hex(8)}."
            f"{extension}"
        )


        # Simpan file
        photo_path = os.path.join(
            PROFILE_UPLOAD_FOLDER,
            filename
        )

        photo.save(photo_path)


        # Path yang disimpan di database
        profile_photo_path = (
            f"uploads/profile_photos/{filename}"
        )


        # Update database
        cursor.execute("""
            UPDATE users
            SET profile_photo = %s
            WHERE id = %s
        """, (
            profile_photo_path,
            user_id
        ))

        conn.commit()


        # Hapus foto lama
        if old_photo:

            old_filename = os.path.basename(old_photo)

            old_file_path = os.path.join(
                PROFILE_UPLOAD_FOLDER,
                old_filename
            )

            if os.path.exists(old_file_path):

                try:
                    os.remove(old_file_path)

                except OSError:
                    pass


        flash(
            "Foto profil berhasil diperbarui.",
            "success"
        )

    except Exception as e:

        conn.rollback()

        # Jika database gagal update,
        # hapus file baru yang sudah terlanjur dibuat
        if "photo_path" in locals() and os.path.exists(photo_path):

            try:
                os.remove(photo_path)
            except OSError:
                pass

        print("ERROR UPLOAD PROFILE:", e)

        flash(
            "Terjadi kesalahan saat mengupload foto.",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()


    return redirect(url_for("profile"))
    
    
# ==========================================================
# GLOBAL USER PROFILE
# ==========================================================

@app.context_processor
def inject_current_user():

    if "user_id" not in session:

        return {
            "current_user": None
        }

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                username,
                email,
                role,
                profile_photo
            FROM users
            WHERE id = %s
            """,
            (session["user_id"],)
        )

        current_user = cursor.fetchone()

    finally:

        cursor.close()
        conn.close()

    return {
        "current_user": current_user
    }
    
# ==========================================================
# DASHBOARD
# ==========================================================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==========================================
        # STATISTIK MESIN
        # ==========================================

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM machines
        """)
        total_machines = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM machines
            WHERE status = 'Normal'
        """)
        normal_machines = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM machines
            WHERE status = 'Rusak'
        """)
        damaged_machines = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM machines
            WHERE status = 'Maintenance'
        """)
        maintenance_machines = cursor.fetchone()["total"]


        # ==========================================
        # STATISTIK LAPORAN KERUSAKAN
        # ==========================================

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
            WHERE status = 'Menunggu Verifikasi'
        """)
        pending_reports = cursor.fetchone()["total"]


        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
            WHERE status = 'Disetujui'
        """)
        approved_reports = cursor.fetchone()["total"]


        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
            WHERE status = 'Dalam Perbaikan'
        """)
        repair_reports = cursor.fetchone()["total"]


        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
            WHERE status = 'Menunggu Approval Penyelesaian'
        """)
        completion_reports = cursor.fetchone()["total"]


        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
            WHERE status = 'Selesai'
        """)
        completed_reports = cursor.fetchone()["total"]


        # ==========================================
        # TOTAL LAPORAN
        # ==========================================

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM damage_reports
        """)
        total_damage_reports = cursor.fetchone()["total"]


        # ==========================================
        # AKTIVITAS TERBARU
        # ==========================================

        cursor.execute("""
            SELECT
                dr.id,
                dr.damage_type,
                dr.status,
                dr.reported_at,

                m.machine_code,
                m.machine_name,

                u.full_name AS reporter_name

            FROM damage_reports dr

            JOIN machines m
                ON dr.machine_id = m.id

            JOIN users u
                ON dr.reported_by = u.id

            ORDER BY dr.reported_at DESC

            LIMIT 8
        """)

        recent_activities = cursor.fetchall()


    finally:

        cursor.close()
        conn.close()


    return render_template(
        "dashboard.html",

        username=session["username"],
        role=session["role"],

        total_machines=total_machines,
        normal_machines=normal_machines,
        damaged_machines=damaged_machines,
        maintenance_machines=maintenance_machines,

        total_damage_reports=total_damage_reports,
        pending_reports=pending_reports,
        approved_reports=approved_reports,
        repair_reports=repair_reports,
        completion_reports=completion_reports,
        completed_reports=completed_reports,

        recent_activities=recent_activities
    )

# ==========================================================
# DATA MESIN
# ==========================================================

@app.route("/machines")
@role_required(ALL_ROLES)
def machines():

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT *
            FROM machines
            ORDER BY id DESC
            """
        )

        machines_data = cursor.fetchall()

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "machines.html",
        machines=machines_data
    )


# ==========================================================
# DETAIL MESIN
# ==========================================================

@app.route("/machines/<int:machine_id>")
@role_required(ALL_ROLES)
def machine_detail(machine_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==========================================
        # DATA MESIN
        # ==========================================

        cursor.execute(
            """
            SELECT
                id,
                machine_code,
                machine_name,
                description,
                department,
                location,
                status
            FROM machines
            WHERE id = %s
            """,
            (machine_id,)
        )

        machine = cursor.fetchone()


        if not machine:

            flash(
                "Data mesin tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("machines")
            )


        # ==========================================
        # PERBAIKAN YANG SEDANG BERJALAN
        # ==========================================

        cursor.execute(
            """
            SELECT

                dr.id AS damage_report_id,

                dr.damage_type,
                dr.description AS damage_description,
                dr.severity,
                dr.status AS damage_status,
                dr.reported_at,

                dr.assigned_to,

                technician.full_name AS technician_name,
                technician.username AS technician_username,

                rr.id AS repair_report_id,
                rr.repair_description,
                rr.repair_action,
                rr.result,
                rr.status AS repair_status,
                rr.created_at AS repair_started_at

            FROM damage_reports dr

            LEFT JOIN users AS technician
                ON dr.assigned_to = technician.id

            LEFT JOIN repair_reports rr
                ON rr.damage_report_id = dr.id

            WHERE dr.machine_id = %s

              AND dr.status IN (
                    'Dalam Perbaikan',
                    'Menunggu Approval Penyelesaian'
              )

            ORDER BY dr.id DESC

            LIMIT 1
            """,
            (machine_id,)
        )

        current_repair = cursor.fetchone()


        # ==========================================
        # RIWAYAT KERUSAKAN / PERBAIKAN
        # ==========================================

        cursor.execute(
            """
            SELECT

                dr.id AS damage_report_id,

                dr.damage_type,
                dr.description AS damage_description,
                dr.severity,
                dr.status AS damage_status,
                dr.reported_at,

                dr.assigned_to,

                technician.full_name AS technician_name,

                rr.id AS repair_report_id,
                rr.repair_description,
                rr.repair_action,
                rr.result,
                rr.status AS repair_status,
                rr.created_at AS repair_created_at,
                rr.verified_at AS repair_verified_at,

                verifier.full_name AS verifier_name

            FROM damage_reports dr

            LEFT JOIN users AS technician
                ON dr.assigned_to = technician.id

            LEFT JOIN repair_reports rr
                ON rr.damage_report_id = dr.id

            LEFT JOIN users AS verifier
                ON rr.verified_by = verifier.id

            WHERE dr.machine_id = %s

            ORDER BY dr.id DESC, rr.id DESC
            """,
            (machine_id,)
        )

        repair_history = cursor.fetchall()


    finally:

        cursor.close()
        conn.close()


    return render_template(
        "machine_detail.html",

        machine=machine,

        current_repair=current_repair,

        repair_history=repair_history
    )


# ==========================================================
# TAMBAH MESIN
# ==========================================================

@app.route(
    "/machines/add",
    methods=["GET", "POST"]
)
@role_required([
    "Admin",
    "Kepala Teknisi"
])
def add_machine():

    if request.method == "POST":

        machine_code = request.form["machine_code"].strip()
        machine_name = request.form["machine_name"].strip()
        department = request.form["department"].strip()
        location = request.form["location"].strip()
        description = request.form["description"].strip()

        conn = get_db_connection()
        cursor = conn.cursor()

        try:

            cursor.execute(
                """
                INSERT INTO machines
                (
                    machine_code,
                    machine_name,
                    department,
                    location,
                    description
                )
                VALUES
                (%s, %s, %s, %s, %s)
                """,
                (
                    machine_code,
                    machine_name,
                    department,
                    location,
                    description
                )
            )

            conn.commit()

            flash(
                "Mesin berhasil ditambahkan.",
                "success"
            )

        except mysql.connector.Error as err:

            conn.rollback()

            flash(
                f"Gagal menambahkan mesin: {err}",
                "danger"
            )

        finally:

            cursor.close()
            conn.close()

        return redirect(
            url_for("machines")
        )

    return render_template(
        "add_machine.html"
    )


# ==========================================================
# ADMIN
# ==========================================================

@app.route("/admin")
@role_required(["Admin"])
def admin():

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute("""
            SELECT
                id,
                work_id,
                full_name,
                username,
                email,
                role,
                status,
                profile_photo
            FROM users
            ORDER BY id DESC
        """)

        users = cursor.fetchall()

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            """
        )

        total_users = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE status = 'pending'
            """
        )

        pending_users = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE status = 'approved'
            """
        )

        approved_users = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE status = 'rejected'
            """
        )

        rejected_users = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE status = 'inactive'
            """
        )

        inactive_users = cursor.fetchone()["total"]

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "admin.html",
        users=users,
        total_users=total_users,
        pending_users=pending_users,
        approved_users=approved_users,
        rejected_users=rejected_users,
        inactive_users=inactive_users
    )


# ==========================================================
# APPROVE USER
# ==========================================================

@app.route(
    "/admin/approve/<int:user_id>",
    methods=["POST"]
)
@role_required(["Admin"])
def approve_user(user_id):

    role = request.form.get("role", "").strip()


    allowed_roles = [
        "Admin",
        "SPV",
        "Kepala Teknisi",
        "Teknisi",
        "Operator",
        "Kepala Departemen"
    ]


    if role not in allowed_roles:

        flash(
            "Silakan pilih role terlebih dahulu.",
            "warning"
        )

        return redirect(
            url_for("admin")
        )


    conn = get_db_connection()
    cursor = conn.cursor()

    try:

        cursor.execute(
            """
            UPDATE users
            SET
                role = %s,
                status = 'approved'
            WHERE id = %s
            AND status = 'pending'
            """,
            (
                role,
                user_id
            )
        )

        conn.commit()


        if cursor.rowcount == 0:

            flash(
                "User tidak ditemukan atau sudah diproses.",
                "warning"
            )

        else:

            flash(
                f"User berhasil di-approve sebagai {role}.",
                "success"
            )


    except Exception as err:

        conn.rollback()

        print(
            "Approve user error:",
            err
        )

        flash(
            "Gagal melakukan approve user.",
            "danger"
        )


    finally:

        cursor.close()
        conn.close()


    return redirect(
        url_for("admin")
    )


# ==========================================================
# REJECT USER
# ==========================================================

@app.route("/admin/users/<int:user_id>/reject", methods=["POST"])
@role_required(["Admin"])
def reject_user(user_id):

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            DELETE FROM users
            WHERE id = %s
              AND status = 'pending'
            """,
            (user_id,)
        )

        conn.commit()

        flash("Pendaftaran user ditolak dan data telah dihapus.", "success")

    except Exception as err:
        conn.rollback()
        flash(f"Gagal menolak user: {err}", "danger")

    finally:
        cursor.close()
        conn.close()

    return redirect(url_for("admin"))

# ==========================================================
# CHANGE USER ROLE
# ==========================================================

@app.route(
    "/admin/change-role/<int:user_id>",
    methods=["POST"]
)
@role_required(["Admin"])
def change_user_role(user_id):

    role = request.form.get("role")

    allowed_roles = [
        "SPV",
        "Kepala Teknisi",
        "Operator",
        "Teknisi",
        "Kepala Departemen"
    ]

    if role not in allowed_roles:

        flash(
            "Role yang dipilih tidak valid.",
            "danger"
        )

        return redirect(
            url_for("admin")
        )

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                username,
                role,
                status
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash(
                "User tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("admin")
            )

        if user["role"] == "Admin":

            flash(
                "Role akun Admin tidak dapat diubah.",
                "warning"
            )

            return redirect(
                url_for("admin")
            )

        if user["status"] != "approved":

            flash(
                "Role hanya dapat diubah untuk user approved.",
                "warning"
            )

            return redirect(
                url_for("admin")
            )

        cursor.execute(
            """
            UPDATE users
            SET role = %s
            WHERE id = %s
            """,
            (
                role,
                user_id
            )
        )

        conn.commit()

        flash(
            f"Role user {user['username']} berhasil diubah menjadi {role}.",
            "success"
        )

    except Exception as err:

        conn.rollback()

        flash(
            f"Gagal mengubah role: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for("admin")
    )


# ==========================================================
# CHANGE USER STATUS
# ==========================================================

@app.route(
    "/admin/change-status/<int:user_id>",
    methods=["POST"]
)
@role_required(["Admin"])
def change_user_status(user_id):

    action = request.form.get("action")

    if action not in [
        "activate",
        "deactivate"
    ]:

        flash(
            "Aksi tidak valid.",
            "danger"
        )

        return redirect(
            url_for("admin")
        )

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                username,
                role,
                status
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash(
                "User tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("admin")
            )

        if (
            user["role"] == "Admin"
            and action == "deactivate"
        ):

            flash(
                "Akun Admin tidak dapat dinonaktifkan.",
                "warning"
            )

            return redirect(
                url_for("admin")
            )

        if (
            user["id"] == session["user_id"]
            and action == "deactivate"
        ):

            flash(
                "Kamu tidak dapat menonaktifkan akun sendiri.",
                "warning"
            )

            return redirect(
                url_for("admin")
            )

        if action == "deactivate":

            if user["status"] != "approved":

                flash(
                    "Hanya user approved yang dapat dinonaktifkan.",
                    "warning"
                )

                return redirect(
                    url_for("admin")
                )

            cursor.execute(
                """
                UPDATE users
                SET status = 'inactive'
                WHERE id = %s
                """,
                (user_id,)
            )

            conn.commit()

            flash(
                f"User {user['username']} berhasil dinonaktifkan.",
                "warning"
            )

        elif action == "activate":

            if user["status"] != "inactive":

                flash(
                    "User tersebut tidak sedang inactive.",
                    "warning"
                )

                return redirect(
                    url_for("admin")
                )

            cursor.execute(
                """
                UPDATE users
                SET status = 'approved'
                WHERE id = %s
                """,
                (user_id,)
            )

            conn.commit()

            flash(
                f"User {user['username']} berhasil diaktifkan.",
                "success"
            )

    except Exception as err:

        conn.rollback()

        flash(
            f"Gagal mengubah status user: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for("admin")
    )


# ==========================================================
# DAMAGE REPORT LIST
# ==========================================================

@app.route("/damage-reports")
@role_required(ALL_ROLES)
def damage_reports():

    # ==================================================
    # AMBIL FILTER DARI URL
    # ==================================================

    search = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()
    date = request.args.get("date", "").strip()


    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==================================================
        # QUERY DASAR
        # ==================================================

        query = """
            SELECT
                damage_reports.*,
                machines.machine_code,
                machines.machine_name,
                users.full_name AS reporter_name,
                technician.full_name AS technician_name

            FROM damage_reports

            JOIN machines
                ON damage_reports.machine_id = machines.id

            JOIN users
                ON damage_reports.reported_by = users.id

            LEFT JOIN users AS technician
                ON damage_reports.assigned_to = technician.id

            WHERE 1=1
        """

        params = []


        # ==================================================
        # SEARCH
        # ==================================================

        if search:

            query += """
                AND (
                    machines.machine_code LIKE %s
                    OR machines.machine_name LIKE %s
                    OR users.full_name LIKE %s
                    OR damage_reports.damage_type LIKE %s
                    OR damage_reports.description LIKE %s
                )
            """

            search_value = f"%{search}%"

            params.extend([
                search_value,
                search_value,
                search_value,
                search_value,
                search_value
            ])


        # ==================================================
        # FILTER TINGKAT KERUSAKAN
        # ==================================================

        if severity:

            query += """
                AND damage_reports.severity = %s
            """

            params.append(severity)


        # ==================================================
        # FILTER STATUS
        # ==================================================

        if status:

            query += """
                AND damage_reports.status = %s
            """

            params.append(status)


        # ==================================================
        # FILTER TANGGAL
        # ==================================================

        if date:

            query += """
                AND DATE(damage_reports.reported_at) = %s
            """

            params.append(date)


        # ==================================================
        # URUTKAN TERBARU
        # ==================================================

        query += """
            ORDER BY damage_reports.id DESC
        """


        # ==================================================
        # EKSEKUSI
        # ==================================================

        cursor.execute(
            query,
            params
        )

        reports = cursor.fetchall()


    finally:

        cursor.close()
        conn.close()


    # ==================================================
    # KIRIM KE TEMPLATE
    # ==================================================

    return render_template(
        "damage_reports.html",
        reports=reports,
        search=search,
        severity=severity,
        status=status,
        date=date
    )


# ==========================================================
# DAMAGE REPORT DETAIL
# ==========================================================

@app.route(
    "/damage-reports/<int:report_id>"
)
@role_required(ALL_ROLES)
def damage_report_detail(report_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==================================================
        # DATA LAPORAN KERUSAKAN
        # ==================================================

        cursor.execute(
            """
            SELECT

                damage_reports.*,

                machines.machine_code,
                machines.machine_name,
                machines.department,
                machines.location,

                reporter.full_name AS reporter_name,
                reporter.username AS reporter_username,

                verifier.full_name AS verifier_name,
                verifier.username AS verifier_username,

                technician.full_name AS technician_name,
                technician.username AS technician_username

            FROM damage_reports

            JOIN machines
                ON damage_reports.machine_id = machines.id

            JOIN users AS reporter
                ON damage_reports.reported_by = reporter.id

            LEFT JOIN users AS verifier
                ON damage_reports.verified_by = verifier.id

            LEFT JOIN users AS technician
                ON damage_reports.assigned_to = technician.id

            WHERE damage_reports.id = %s
            """,
            (report_id,)
        )

        report = cursor.fetchone()

        if not report:

            flash(
                "Laporan kerusakan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("damage_reports")
            )


        # ==================================================
        # AMBIL LAPORAN PERBAIKAN TERBARU
        # ==================================================

        cursor.execute(
            """
            SELECT

                rr.*,

                technician.full_name AS technician_name,
                technician.username AS technician_username,

                verifier.full_name AS verifier_name,
                verifier.username AS verifier_username

            FROM repair_reports AS rr

            JOIN users AS technician
                ON rr.technician_id = technician.id

            LEFT JOIN users AS verifier
                ON rr.verified_by = verifier.id

            WHERE rr.damage_report_id = %s

            ORDER BY rr.id DESC

            LIMIT 1
            """,
            (report_id,)
        )

        latest_repair = cursor.fetchone()


        # ==================================================
        # DAFTAR TEKNISI
        # ==================================================

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                username
            FROM users
            WHERE role = 'Teknisi'
              AND status = 'approved'
            ORDER BY full_name ASC
            """
        )

        technicians = cursor.fetchall()


    finally:

        cursor.close()
        conn.close()


    # ==================================================
    # KIRIM DATA KE TEMPLATE
    # ==================================================

    return render_template(
        "damage_report_detail.html",
        report=report,
        technicians=technicians,
        latest_repair=latest_repair
    )


# ==========================================================
# APPROVE DAMAGE REPORT
# ==========================================================

@app.route(
    "/damage-reports/<int:report_id>/approve",
    methods=["POST"]
)
@role_required([
    "SPV",
    "Admin"
])
def approve_damage_report(report_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                status
            FROM damage_reports
            WHERE id = %s
            """,
            (report_id,)
        )

        report = cursor.fetchone()

        if not report:

            flash(
                "Laporan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("damage_reports")
            )

        if report["status"] != "Menunggu Verifikasi":

            flash(
                "Laporan sudah diverifikasi sebelumnya.",
                "warning"
            )

            return redirect(
                url_for(
                    "damage_report_detail",
                    report_id=report_id
                )
            )

        cursor.execute(
            """
            UPDATE damage_reports
            SET
                status = 'Disetujui',
                verified_by = %s,
                verified_at = NOW()
            WHERE id = %s
            """,
            (
                session["user_id"],
                report_id
            )
        )

        conn.commit()

        flash(
            "Laporan berhasil disetujui.",
            "success"
        )

    except Exception as err:

        conn.rollback()

        flash(
            f"Gagal menyetujui laporan: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for(
            "damage_report_detail",
            report_id=report_id
        )
    )


# ==========================================================
# REJECT DAMAGE REPORT
# ==========================================================

@app.route(
    "/damage-reports/<int:report_id>/reject",
    methods=["POST"]
)
@role_required([
    "SPV",
    "Admin"
])
def reject_damage_report(report_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                status
            FROM damage_reports
            WHERE id = %s
            """,
            (report_id,)
        )

        report = cursor.fetchone()

        if not report:

            flash(
                "Laporan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("damage_reports")
            )

        if report["status"] != "Menunggu Verifikasi":

            flash(
                "Laporan sudah diverifikasi sebelumnya.",
                "warning"
            )

            return redirect(
                url_for(
                    "damage_report_detail",
                    report_id=report_id
                )
            )

        cursor.execute(
            """
            UPDATE damage_reports
            SET
                status = 'Ditolak',
                verified_by = %s,
                verified_at = NOW()
            WHERE id = %s
            """,
            (
                session["user_id"],
                report_id
            )
        )

        conn.commit()

        flash(
            "Laporan berhasil ditolak.",
            "warning"
        )

    except Exception as err:

        conn.rollback()

        flash(
            f"Gagal menolak laporan: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for(
            "damage_report_detail",
            report_id=report_id
        )
    )


# ==========================================================
# ADD DAMAGE REPORT
# ==========================================================

@app.route(
    "/damage-reports/add",
    methods=["GET", "POST"]
)
@role_required([
    "Operator",
    "Admin"
])
def add_damage_report():

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                machine_code,
                machine_name
            FROM machines
            ORDER BY machine_code ASC
            """
        )

        machines_data = cursor.fetchall()

        if request.method == "POST":

            machine_id = request.form.get("machine_id")
            damage_type = request.form.get(
                "damage_type",
                ""
            ).strip()

            description = request.form.get(
                "description",
                ""
            ).strip()

            severity = request.form.get("severity")

            photo = request.files.get("photo")
            video = request.files.get("video")

            if not machine_id:

                flash(
                    "Silakan pilih mesin.",
                    "warning"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            if not damage_type:

                flash(
                    "Jenis kerusakan wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            if not description:

                flash(
                    "Deskripsi kerusakan wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            if severity not in [
                "Ringan",
                "Sedang",
                "Berat"
            ]:

                flash(
                    "Tingkat kerusakan tidak valid.",
                    "warning"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            cursor.execute(
                """
                SELECT
                    id,
                    machine_code,
                    machine_name
                FROM machines
                WHERE id = %s
                """,
                (machine_id,)
            )

            machine = cursor.fetchone()

            if not machine:

                flash(
                    "Mesin tidak ditemukan.",
                    "danger"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            if (
                photo
                and photo.filename
                and not allowed_file(
                    photo.filename,
                    ALLOWED_PHOTO_EXTENSIONS
                )
            ):

                flash(
                    "Format foto tidak diperbolehkan. Gunakan JPG, JPEG, atau PNG.",
                    "danger"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            if (
                video
                and video.filename
                and not allowed_file(
                    video.filename,
                    ALLOWED_VIDEO_EXTENSIONS
                )
            ):

                flash(
                    "Format video tidak diperbolehkan. Gunakan MP4, MOV, atau AVI.",
                    "danger"
                )

                return redirect(
                    url_for("add_damage_report")
                )

            cursor.execute(
                """
                INSERT INTO damage_reports
                (
                    machine_id,
                    reported_by,
                    damage_type,
                    description,
                    severity,
                    photo_path,
                    video_path
                )
                VALUES
                (%s, %s, %s, %s, %s, NULL, NULL)
                """,
                (
                    machine_id,
                    session["user_id"],
                    damage_type,
                    description,
                    severity
                )
            )

            report_id = cursor.lastrowid

            os.makedirs(
                app.config["DAMAGE_UPLOAD_FOLDER"],
                exist_ok=True
            )

            report_date = datetime.now().strftime(
                "%Y%m%d"
            )

            machine_code = secure_filename(
                machine["machine_code"]
            )

            photo_path = None
            video_path = None

            if photo and photo.filename:

                extension = (
                    photo.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )

                filename = (
                    f"{report_date}_"
                    f"{machine_code}_"
                    f"report_{report_id}_"
                    f"photo.{extension}"
                )

                photo.save(
                    os.path.join(
                        app.config["DAMAGE_UPLOAD_FOLDER"],
                        filename
                    )
                )

                photo_path = (
                    f"uploads/damage_reports/{filename}"
                )

            if video and video.filename:

                extension = (
                    video.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )

                filename = (
                    f"{report_date}_"
                    f"{machine_code}_"
                    f"report_{report_id}_"
                    f"video.{extension}"
                )

                video.save(
                    os.path.join(
                        app.config["DAMAGE_UPLOAD_FOLDER"],
                        filename
                    )
                )

                video_path = (
                    f"uploads/damage_reports/{filename}"
                )

            cursor.execute(
                """
                UPDATE damage_reports
                SET
                    photo_path = %s,
                    video_path = %s
                WHERE id = %s
                """,
                (
                    photo_path,
                    video_path,
                    report_id
                )
            )
            # ==================================================
            # UBAH STATUS MESIN MENJADI RUSAK
            # ==================================================

            cursor.execute(
                """
                UPDATE machines
                SET status = 'Rusak'
                WHERE id = %s
                """,
                (machine_id,)
            )

            conn.commit()

            flash(
                "Laporan kerusakan berhasil dibuat.",
                "success"
            )

            return redirect(
                url_for("damage_reports")
            )

    except Exception as err:

        conn.rollback()

        print(
            "Add damage report error:",
            err
        )

        flash(
            f"Gagal membuat laporan: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "add_damage_report.html",
        machines=machines_data
    )


# ==========================================================
# ASSIGN TEKNISI
# ==========================================================

@app.route(
    "/damage-reports/<int:report_id>/assign",
    methods=["POST"]
)
@role_required([
    "Kepala Teknisi",
    "Admin"
])
def assign_technician(report_id):

    technician_id = request.form.get(
        "technician_id"
    )

    if not technician_id:

        flash(
            "Silakan pilih teknisi terlebih dahulu.",
            "warning"
        )

        return redirect(
            url_for(
                "damage_report_detail",
                report_id=report_id
            )
        )

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                username
            FROM users
            WHERE id = %s
              AND role = 'Teknisi'
              AND status = 'approved'
            """,
            (technician_id,)
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Teknisi tidak ditemukan atau tidak aktif.",
                "danger"
            )

            return redirect(
                url_for(
                    "damage_report_detail",
                    report_id=report_id
                )
            )

        cursor.execute(
                """
                SELECT
                    id,
                    machine_id,
                    status,
                    assigned_to
                FROM damage_reports
                WHERE id = %s
                """,
                (report_id,)
            )

        report = cursor.fetchone()

        if not report:

            flash(
                "Laporan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("damage_reports")
            )

        if report["status"] != "Disetujui":

            flash(
                "Hanya laporan yang sudah disetujui yang dapat diberikan kepada teknisi.",
                "warning"
            )

            return redirect(
                url_for(
                    "damage_report_detail",
                    report_id=report_id
                )
            )

        cursor.execute(
            """
            UPDATE damage_reports
            SET
                assigned_to = %s,
                status = 'Dalam Perbaikan'
            WHERE id = %s
              AND status = 'Disetujui'
            """,
            (
                technician_id,
                report_id
            )
        )

        cursor.execute(
            """
            UPDATE machines
            SET status = 'Maintenance'
            WHERE id = %s
            """,
            (report["machine_id"],)
        )
        
        conn.commit()

        flash(
            f"Laporan berhasil diberikan kepada {technician['full_name']}.",
            "success"
        )

    except Exception as err:

        conn.rollback()

        flash(
            f"Gagal melakukan assign teknisi: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for(
            "damage_report_detail",
            report_id=report_id
        )
    )


# ==========================================================
# DAFTAR TUGAS TEKNISI
# ==========================================================

@app.route("/technician")
@role_required(["Teknisi"])
def technician_tasks():

    current_user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT

                dr.id,
                dr.damage_type,
                dr.description,
                dr.severity,
                dr.status,
                dr.reported_at,
                dr.assigned_to,
                dr.photo_path,
                dr.video_path,

                m.machine_code,
                m.machine_name,
                m.department,
                m.location,

                reporter.full_name AS reporter_name,

                technician.full_name AS technician_name

            FROM damage_reports dr

            JOIN machines m
                ON dr.machine_id = m.id

            JOIN users reporter
                ON dr.reported_by = reporter.id

            LEFT JOIN users technician
                ON dr.assigned_to = technician.id

            WHERE dr.assigned_to = %s
              AND dr.status = 'Dalam Perbaikan'

            ORDER BY dr.id DESC
            """,
            (current_user_id,)
        )

        tasks = cursor.fetchall()

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "technician_tasks.html",
        tasks=tasks
    )


# ==========================================================
# DETAIL TUGAS TEKNISI
# ==========================================================

@app.route(
    "/technician/task/<int:report_id>"
)
@role_required(["Teknisi"])
def technician_task_detail(report_id):

    current_user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT

                dr.*,

                m.machine_code,
                m.machine_name,
                m.department,
                m.location,

                reporter.full_name AS reporter_name,

                technician.full_name AS technician_name

            FROM damage_reports dr

            JOIN machines m
                ON dr.machine_id = m.id

            JOIN users reporter
                ON dr.reported_by = reporter.id

            LEFT JOIN users technician
                ON dr.assigned_to = technician.id

            WHERE dr.id = %s
              AND dr.assigned_to = %s
            """,
            (
                report_id,
                current_user_id
            )
        )

        report = cursor.fetchone()

        if not report:

            flash(
                "Tugas tidak ditemukan atau bukan tugas kamu.",
                "danger"
            )

            return redirect(
                url_for("technician_tasks")
            )

        cursor.execute(
            """
            SELECT

                rr.*,

                technician.full_name AS technician_name,

                verifier.full_name AS verifier_name

            FROM repair_reports rr

            JOIN users technician
                ON rr.technician_id = technician.id

            LEFT JOIN users verifier
                ON rr.verified_by = verifier.id

            WHERE rr.damage_report_id = %s

            ORDER BY rr.id DESC

            LIMIT 1
            """,
            (report_id,)
        )

        latest_repair = cursor.fetchone()

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "technician_task_detail.html",
        report=report,
        latest_repair=latest_repair
    )


# ==========================================================
# TAMBAH LAPORAN PERBAIKAN
# ==========================================================

@app.route(
    "/technician/task/<int:report_id>/repair",
    methods=["GET", "POST"]
)
@role_required(["Teknisi"])
def add_repair_report(report_id):

    current_user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # ==================================================
        # CEK DAMAGE REPORT
        # ==================================================

        cursor.execute(
            """
            SELECT
                dr.*,
                m.machine_code,
                m.machine_name,
                m.department,
                m.location
            FROM damage_reports dr
            JOIN machines m
                ON dr.machine_id = m.id
            WHERE dr.id = %s
              AND dr.assigned_to = %s
            """,
            (
                report_id,
                current_user_id
            )
        )

        report = cursor.fetchone()

        if not report:

            flash(
                "Tugas tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("technician_tasks")
            )


        # ==================================================
        # CEK STATUS DAMAGE REPORT
        # ==================================================

        if report["status"] != "Dalam Perbaikan":

            flash(
                "Laporan ini tidak sedang dalam proses perbaikan.",
                "warning"
            )

            return redirect(
                url_for(
                    "technician_task_detail",
                    report_id=report_id
                )
            )


        # ==================================================
        # CEK LAPORAN PERBAIKAN TERAKHIR
        # ==================================================

        cursor.execute(
            """
            SELECT
                id,
                status
            FROM repair_reports
            WHERE damage_report_id = %s
            ORDER BY id DESC
            LIMIT 1
            """,
            (report_id,)
        )

        latest_repair = cursor.fetchone()


        if latest_repair:

            # ----------------------------------------------
            # MASIH MENUNGGU APPROVAL
            # ----------------------------------------------

            if latest_repair["status"] == "Menunggu Approval Penyelesaian":

                flash(
                    "Laporan perbaikan sebelumnya masih menunggu approval Kepala Teknisi.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "technician_task_detail",
                        report_id=report_id
                    )
                )


            # ----------------------------------------------
            # SUDAH DISETUJUI
            # ----------------------------------------------

            if latest_repair["status"] == "Disetujui":

                flash(
                    "Laporan perbaikan sudah disetujui.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "technician_task_detail",
                        report_id=report_id
                    )
                )


            # ----------------------------------------------
            # SUDAH SELESAI
            # ----------------------------------------------

            if latest_repair["status"] == "Selesai":

                flash(
                    "Laporan perbaikan sudah selesai.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "technician_task_detail",
                        report_id=report_id
                    )
                )


            # ----------------------------------------------
            # DITOLAK
            # ----------------------------------------------
            #
            # Jika status Ditolak, teknisi diperbolehkan
            # mengirim laporan perbaikan kembali.
            #
            # Tidak perlu return di sini.
            # ----------------------------------------------


        # ==================================================
        # FORM SUBMIT
        # ==================================================

        if request.method == "POST":

            repair_description = request.form.get(
                "repair_description",
                ""
            ).strip()

            repair_action = request.form.get(
                "repair_action",
                ""
            ).strip()

            result = request.form.get(
                "result",
                ""
            ).strip()

            photo = request.files.get("photo")
            video = request.files.get("video")


            # ==================================================
            # VALIDASI INPUT
            # ==================================================

            if not repair_description:

                flash(
                    "Deskripsi perbaikan wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "add_repair_report",
                        report_id=report_id
                    )
                )


            if not repair_action:

                flash(
                    "Tindakan perbaikan wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "add_repair_report",
                        report_id=report_id
                    )
                )


            if not result:

                flash(
                    "Hasil perbaikan wajib diisi.",
                    "warning"
                )

                return redirect(
                    url_for(
                        "add_repair_report",
                        report_id=report_id
                    )
                )


            # ==================================================
            # VALIDASI FOTO
            # ==================================================

            if (
                photo
                and photo.filename
                and not allowed_file(
                    photo.filename,
                    ALLOWED_PHOTO_EXTENSIONS
                )
            ):

                flash(
                    "Format foto tidak diperbolehkan.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "add_repair_report",
                        report_id=report_id
                    )
                )


            # ==================================================
            # VALIDASI VIDEO
            # ==================================================

            if (
                video
                and video.filename
                and not allowed_file(
                    video.filename,
                    ALLOWED_VIDEO_EXTENSIONS
                )
            ):

                flash(
                    "Format video tidak diperbolehkan.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "add_repair_report",
                        report_id=report_id
                    )
                )


            # ==================================================
            # PATH AWAL
            # ==================================================

            photo_path = None
            video_path = None


            # ==================================================
            # BUAT FOLDER
            # ==================================================

            os.makedirs(
                app.config["REPAIR_UPLOAD_FOLDER"],
                exist_ok=True
            )


            report_date = datetime.now().strftime(
                "%Y%m%d"
            )


            machine_code = secure_filename(
                report["machine_code"]
            )


            # ==================================================
            # STATUS AWAL
            # ==================================================

            repair_status = "Menunggu Approval Penyelesaian"


            # ==================================================
            # INSERT REPAIR REPORT
            # ==================================================

            cursor.execute(
                """
                INSERT INTO repair_reports (
                    damage_report_id,
                    technician_id,
                    status,
                    repair_description,
                    repair_action,
                    result,
                    photo_path,
                    video_path
                )
                VALUES (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    report_id,
                    current_user_id,
                    repair_status,
                    repair_description,
                    repair_action,
                    result,
                    photo_path,
                    video_path
                )
            )


            repair_id = cursor.lastrowid


            # ==================================================
            # PAKSA STATUS SETELAH INSERT
            # ==================================================

            cursor.execute(
                """
                UPDATE repair_reports
                SET status = %s
                WHERE id = %s
                """,
                (
                    repair_status,
                    repair_id
                )
            )


            # ==================================================
            # FOTO
            # ==================================================

            if photo and photo.filename:

                extension = (
                    photo.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )


                filename = (
                    f"{report_date}_"
                    f"{machine_code}_"
                    f"repair_{repair_id}_"
                    f"photo.{extension}"
                )


                photo.save(
                    os.path.join(
                        app.config["REPAIR_UPLOAD_FOLDER"],
                        filename
                    )
                )


                photo_path = (
                    f"uploads/repair_reports/{filename}"
                )


            # ==================================================
            # VIDEO
            # ==================================================

            if video and video.filename:

                extension = (
                    video.filename
                    .rsplit(".", 1)[1]
                    .lower()
                )


                filename = (
                    f"{report_date}_"
                    f"{machine_code}_"
                    f"repair_{repair_id}_"
                    f"video.{extension}"
                )


                video.save(
                    os.path.join(
                        app.config["REPAIR_UPLOAD_FOLDER"],
                        filename
                    )
                )


                video_path = (
                    f"uploads/repair_reports/{filename}"
                )


            # ==================================================
            # UPDATE PATH FILE
            # ==================================================

            cursor.execute(
                """
                UPDATE repair_reports
                SET
                    photo_path = %s,
                    video_path = %s,
                    status = %s
                WHERE id = %s
                """,
                (
                    photo_path,
                    video_path,
                    repair_status,
                    repair_id
                )
            )


            # ==================================================
            # UPDATE DAMAGE REPORT
            # ==================================================

            cursor.execute(
                """
                UPDATE damage_reports
                SET status = 'Menunggu Approval Penyelesaian'
                WHERE id = %s
                  AND assigned_to = %s
                  AND status = 'Dalam Perbaikan'
                """,
                (
                    report_id,
                    current_user_id
                )
            )


            # ==================================================
            # CEK HASIL SEBELUM COMMIT
            # ==================================================

            cursor.execute(
                """
                SELECT
                    id,
                    damage_report_id,
                    technician_id,
                    status
                FROM repair_reports
                WHERE id = %s
                """,
                (repair_id,)
            )

            check_repair = cursor.fetchone()


            print(
                "======================================"
            )

            print(
                "REPAIR REPORT BERHASIL DIBUAT"
            )

            print(
                "Repair ID:",
                repair_id
            )

            print(
                "Damage Report ID:",
                report_id
            )

            print(
                "Status:",
                check_repair["status"]
            )

            print(
                "======================================"
            )


            # ==================================================
            # COMMIT
            # ==================================================

            conn.commit()


            # ==================================================
            # PESAN SUKSES
            # ==================================================

            flash(
                "Laporan hasil perbaikan berhasil dikirim dan menunggu approval Kepala Teknisi.",
                "success"
            )


            return redirect(
                url_for(
                    "technician_task_detail",
                    report_id=report_id
                )
            )


    except Exception as err:

        conn.rollback()

        print(
            "======================================"
        )

        print(
            "ADD REPAIR REPORT ERROR:"
        )

        print(
            err
        )

        print(
            "======================================"
        )


        flash(
            f"Gagal membuat laporan perbaikan: {err}",
            "danger"
        )


        return redirect(
            url_for(
                "technician_task_detail",
                report_id=report_id
            )
        )


    finally:

        cursor.close()
        conn.close()


    return render_template(
        "add_repair_report.html",
        report=report
    )
# ==========================================================
# DAFTAR LAPORAN PERBAIKAN
# ==========================================================

@app.route("/repair-reports")
@role_required([
    "Kepala Teknisi",
    "Admin"
])
def repair_reports():

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT

                rr.*,

                dr.damage_type,
                dr.description AS damage_description,
                dr.severity,
                dr.status AS damage_status,

                m.machine_code,
                m.machine_name,

                technician.full_name AS technician_name,

                verifier.full_name AS verifier_name

            FROM repair_reports rr

            JOIN damage_reports dr
                ON rr.damage_report_id = dr.id

            JOIN machines m
                ON dr.machine_id = m.id

            JOIN users technician
                ON rr.technician_id = technician.id

            LEFT JOIN users verifier
                ON rr.verified_by = verifier.id

            ORDER BY rr.id DESC
            """
        )

        reports = cursor.fetchall()

    finally:

        cursor.close()
        conn.close()

    return render_template(
        "repair_reports.html",
        reports=reports
    )


# ==========================================================
# DETAIL LAPORAN PERBAIKAN
# ==========================================================

@app.route(
    "/repair-reports/<int:repair_id>"
)
@role_required([
    "Kepala Teknisi",
    "Admin"
])
def repair_report_detail(repair_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT

                rr.*,

                dr.machine_id,
                dr.damage_type,
                dr.description AS damage_description,
                dr.severity,
                dr.status AS damage_status,

                m.machine_code,
                m.machine_name,
                m.department,
                m.location,

                technician.full_name AS technician_name,
                technician.username AS technician_username,

                verifier.full_name AS verifier_name,
                verifier.username AS verifier_username

            FROM repair_reports rr

            JOIN damage_reports dr
                ON rr.damage_report_id = dr.id

            JOIN machines m
                ON dr.machine_id = m.id

            JOIN users technician
                ON rr.technician_id = technician.id

            LEFT JOIN users verifier
                ON rr.verified_by = verifier.id

            WHERE rr.id = %s
            """,
            (repair_id,)
        )

        repair = cursor.fetchone()

    finally:

        cursor.close()
        conn.close()

    if not repair:

        flash(
            "Laporan perbaikan tidak ditemukan.",
            "danger"
        )

        return redirect(
            url_for("repair_reports")
        )

    return render_template(
        "repair_report_detail.html",
        report=repair
    )


# ==========================================================
# APPROVE REPAIR REPORT
# ==========================================================

@app.route(
    "/repair-reports/<int:repair_id>/approve",
    methods=["POST"]
)
@role_required([
    "Kepala Teknisi",
    "Admin"
])
def approve_repair_report(repair_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # --------------------------------------------------
        # CEK LAPORAN PERBAIKAN
        # --------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.damage_report_id,
                rr.status AS repair_status,

                dr.status AS damage_status,
                dr.machine_id

            FROM repair_reports rr

            JOIN damage_reports dr
                ON rr.damage_report_id = dr.id

            WHERE rr.id = %s
            """,
            (repair_id,)
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Laporan perbaikan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("repair_reports")
            )

        # --------------------------------------------------
        # CEK STATUS REPAIR REPORT
        # --------------------------------------------------

        if repair["repair_status"] != "Menunggu Approval Penyelesaian":

            flash(
                "Laporan perbaikan tidak sedang menunggu approval.",
                "warning"
            )

            return redirect(
                url_for(
                    "repair_report_detail",
                    repair_id=repair_id
                )
            )

        # --------------------------------------------------
        # CEK STATUS DAMAGE REPORT
        # --------------------------------------------------

        if repair["damage_status"] != "Menunggu Approval Penyelesaian":

            flash(
                "Laporan ini belum menunggu approval penyelesaian.",
                "warning"
            )

            return redirect(
                url_for(
                    "repair_report_detail",
                    repair_id=repair_id
                )
            )

        # --------------------------------------------------
        # APPROVE REPAIR REPORT
        # --------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_reports
            SET
                status = 'Disetujui',
                verified_by = %s,
                verified_at = NOW()
            WHERE id = %s
              AND status = 'Menunggu Approval Penyelesaian'
            """,
            (
                session["user_id"],
                repair_id
            )
        )

        # --------------------------------------------------
        # DAMAGE REPORT -> SELESAI
        # --------------------------------------------------

        cursor.execute(
            """
            UPDATE damage_reports
            SET
                status = 'Selesai'
            WHERE id = %s
              AND status = 'Menunggu Approval Penyelesaian'
            """,
            (
                repair["damage_report_id"],
            )
        )

        # --------------------------------------------------
        # MACHINE -> NORMAL
        # --------------------------------------------------

        cursor.execute(
            """
            UPDATE machines
            SET
                status = 'Normal'
            WHERE id = %s
            """,
            (
                repair["machine_id"],
            )
        )

        # --------------------------------------------------
        # COMMIT
        # --------------------------------------------------

        conn.commit()

        flash(
            "Laporan perbaikan disetujui. "
            "Mesin dinyatakan selesai dan kembali Normal.",
            "success"
        )

    except Exception as err:

        conn.rollback()

        print(
            "Approve repair error:",
            err
        )

        flash(
            f"Gagal menyetujui laporan perbaikan: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for(
            "repair_report_detail",
            repair_id=repair_id
        )
    )

# ==========================================================
# REJECT REPAIR REPORT
# ==========================================================

@app.route(
    "/repair-reports/<int:repair_id>/reject",
    methods=["POST"]
)
@role_required([
    "Kepala Teknisi",
    "Admin"
])
def reject_repair_report(repair_id):

    rejection_note = request.form.get(
        "rejection_note",
        ""
    ).strip()

    if not rejection_note:

        flash(
            "Alasan penolakan wajib diisi.",
            "warning"
        )

        return redirect(
            url_for(
                "repair_report_detail",
                repair_id=repair_id
            )
        )

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:

        # --------------------------------------------------
        # CEK LAPORAN PERBAIKAN
        # --------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.damage_report_id,
                rr.status AS repair_status,

                dr.status AS damage_status

            FROM repair_reports rr

            JOIN damage_reports dr
                ON rr.damage_report_id = dr.id

            WHERE rr.id = %s
            """,
            (repair_id,)
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Laporan perbaikan tidak ditemukan.",
                "danger"
            )

            return redirect(
                url_for("repair_reports")
            )

        # --------------------------------------------------
        # CEK STATUS REPAIR REPORT
        # --------------------------------------------------

        if repair["repair_status"] != "Menunggu Verifikasi":

            flash(
                "Laporan perbaikan sudah diverifikasi sebelumnya.",
                "warning"
            )

            return redirect(
                url_for(
                    "repair_report_detail",
                    repair_id=repair_id
                )
            )

        # --------------------------------------------------
        # CEK STATUS DAMAGE REPORT
        # --------------------------------------------------

        if repair["damage_status"] != "Menunggu Approval Penyelesaian":

            flash(
                "Laporan ini belum menunggu approval penyelesaian.",
                "warning"
            )

            return redirect(
                url_for(
                    "repair_report_detail",
                    repair_id=repair_id
                )
            )

        # --------------------------------------------------
        # REJECT REPAIR REPORT
        # --------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_reports
            SET
                status = 'Ditolak',
                rejection_note = %s,
                verified_by = %s,
                verified_at = NOW()
            WHERE id = %s
              AND status = 'Menunggu Verifikasi'
            """,
            (
                rejection_note,
                session["user_id"],
                repair_id
            )
        )

        # --------------------------------------------------
        # DAMAGE REPORT -> KEMBALI DALAM PERBAIKAN
        # --------------------------------------------------

        cursor.execute(
            """
            UPDATE damage_reports
            SET
                status = 'Dalam Perbaikan'
            WHERE id = %s
              AND status = 'Menunggu Approval Penyelesaian'
            """,
            (
                repair["damage_report_id"],
            )
        )

        conn.commit()

        flash(
            "Laporan perbaikan ditolak. Teknisi dapat melakukan perbaikan kembali dan mengirim laporan baru.",
            "warning"
        )

    except Exception as err:

        conn.rollback()

        print(
            "Reject repair error:",
            err
        )

        flash(
            f"Gagal menolak laporan perbaikan: {err}",
            "danger"
        )

    finally:

        cursor.close()
        conn.close()

    return redirect(
        url_for(
            "repair_report_detail",
            repair_id=repair_id
        )
    )
# ==========================================================
# VIEW DAMAGE FILE
# ==========================================================

@app.route(
    "/uploads/damage_reports/<path:filename>"
)
@role_required(ALL_ROLES)
def damage_file(filename):

    return send_from_directory(
        app.config["DAMAGE_UPLOAD_FOLDER"],
        filename
    )


# ==========================================================
# VIEW REPAIR FILE
# ==========================================================

@app.route(
    "/uploads/repair_reports/<path:filename>"
)
@role_required(ALL_ROLES)
def repair_file(filename):

    return send_from_directory(
        app.config["REPAIR_UPLOAD_FOLDER"],
        filename
    )


# ==========================================================
# COMPATIBILITY ROUTE
# ==========================================================
#
# Route ini sengaja dipertahankan supaya template lama
# yang masih memanggil complete_damage_report tidak
# menyebabkan BuildError.
#
# Teknisi TIDAK BOLEH langsung menyelesaikan laporan.
# Status Selesai hanya melalui approve_repair_report().
#

@app.route(
    "/damage-reports/<int:report_id>/complete",
    methods=["POST"]
)
@role_required([
    "Teknisi",
    "Kepala Teknisi",
    "Admin"
])
def complete_damage_report(report_id):

    flash(
        "Penyelesaian laporan dilakukan melalui verifikasi laporan hasil perbaikan.",
        "info"
    )

    return redirect(
        url_for(
            "damage_report_detail",
            report_id=report_id
        )
    )


# ==========================================================
# LOGOUT
# ==========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("login")
    )


# ==========================================================
# ERROR 413
# ==========================================================

@app.errorhandler(413)
def file_too_large(error):

    flash(
        "File terlalu besar. Maksimal ukuran upload adalah 55 MB.",
        "danger"
    )

    if session.get("role") == "Teknisi":

        return redirect(
            url_for("technician_tasks")
        )

    return redirect(
        url_for("add_damage_report")
    )


# ==========================================================
# RUN APPLICATION
# ==========================================================

if __name__ == "__main__":

    app.run(
        debug=True
    )