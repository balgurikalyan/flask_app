import os
import uuid

from flask import (Blueprint, render_template, request, redirect,
                   url_for, flash, send_from_directory, make_response)
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import text

from . import db
from .models import User, Paste, Comment


UPLOAD_FOLDER = '/app/data/uploads'
main = Blueprint("main", __name__)
auth = Blueprint("auth", __name__)


# ---------------------------------------------------------------------------
# Main routes
# ---------------------------------------------------------------------------

@main.route("/")
@login_required
def index():
    # Only show the logged-in user's own pastes.
    # Admin's seeded paste is invisible here — attacker must enumerate IDs.
    pastes = Paste.query.filter_by(user_id=current_user.id)\
                        .order_by(Paste.id.desc()).all()
    return render_template("index.html", pastes=pastes)


@main.route("/pastes/new", methods=["GET", "POST"])
@login_required
def new_paste():
    if request.method == "POST":
        title    = request.form.get("title", "")
        body     = request.form.get("body", "")
        language = request.form.get("language", "text")
        paste    = Paste(title=title, body=body, language=language,
                         user_id=current_user.id)
        db.session.add(paste)
        db.session.commit()
        flash("Paste created.", "success")
        return redirect(url_for("main.index"))
    return render_template("paste_form.html")


@main.route("/pastes/<int:paste_id>/delete", methods=["POST"])
@login_required
def delete_paste(paste_id):
    paste = Paste.query.get_or_404(paste_id)
    db.session.delete(paste)
    db.session.commit()
    flash("Paste deleted.", "info")
    return redirect(url_for("main.index"))


# ---------------------------------------------------------------------------
# Search — clean, no SQL injection (removed Flag 1)
# ---------------------------------------------------------------------------

@main.route('/search')
@login_required
def search():
    q       = request.args.get('q', '')
    results = []

    if q:
        # Safe parameterised query — no injection vulnerability here
        results = db.session.execute(
            text(
                "SELECT paste.id, paste.title, paste.body, paste.created_at, user.username "
                "FROM paste JOIN user ON paste.user_id = user.id "
                "WHERE paste.title LIKE :q"
            ),
            {"q": f"%{q}%"}
        ).fetchall()

    return render_template('search.html', results=results, query=q)


# ---------------------------------------------------------------------------
# VULNERABILITY 1 — Stored XSS
# Flag:    ENPM634{stored_xss_comment_body}
# Hint:    Comment box says "Basic HTML tags are supported"
# Payload: <script>alert(document.cookie)</script>
# Flag lives in a non-httponly cookie named 'flag' set at login.
# ---------------------------------------------------------------------------

@main.route('/pastes/<int:paste_id>/comment', methods=['POST'])
@login_required
def add_comment(paste_id):
    body = request.form.get('body', '').strip()
    if not body:
        flash('Comment cannot be empty.')
        return redirect(url_for('main.paste_detail', paste_id=paste_id))

    # Raw unsanitised input stored directly — XSS executes on render via |safe
    comment = Comment(body=body, paste_id=paste_id, author_id=current_user.id)
    db.session.add(comment)
    db.session.commit()
    return redirect(url_for('main.paste_detail', paste_id=paste_id))


# ---------------------------------------------------------------------------
# VULNERABILITY 2 — IDOR
# Flag:    ENPM634{idor_private_note_exposed}
# Hint:    Home only shows own pastes — attacker notices their paste is /pastes/2
#          and tries /pastes/1 to find the admin's private paste.
# ---------------------------------------------------------------------------

@main.route('/pastes/<int:paste_id>')
@login_required
def paste_detail(paste_id):
    paste = Paste.query.get_or_404(paste_id)
    # INTENTIONALLY MISSING OWNERSHIP CHECK:
    #   if paste.user_id != current_user.id: abort(403)
    comments = Comment.query.filter_by(paste_id=paste_id)\
                             .order_by(Comment.created_at).all()
    return render_template('paste_detail.html', paste=paste, comments=comments)


# ---------------------------------------------------------------------------
# VULNERABILITY 3 — Broken Access Control
# Flag:    ENPM634{broken_access_control_admin}
# Hint:    Nav bar source contains /admin link visible to all logged-in users.
#          Flag shown as System Key on the dashboard page.
# ---------------------------------------------------------------------------

@main.route('/admin')
@login_required
def admin_dashboard():
    # INTENTIONALLY MISSING ROLE CHECK:
    #   if not current_user.is_admin: abort(403)
    users  = User.query.all()
    pastes = Paste.query.order_by(Paste.id.desc()).all()
    # ADMIN_FLAG comes from context_processor in __init__.py — not passed here
    return render_template('admin.html', users=users, pastes=pastes)


# ---------------------------------------------------------------------------
# VULNERABILITY 4 — Unrestricted File Upload
# Flag:    ENPM634{unrestricted_file_upload}
# Hint:    Upload page says "Common filenames may already exist in uploads"
#          flag.txt written to upload folder on first upload, hidden from listing.
#          Attacker visits /uploads/flag.txt directly to read the flag.
# ---------------------------------------------------------------------------

@main.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_file():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    if request.method == 'POST':
        f = request.files.get('file')
        if not f or f.filename == '':
            flash('No file selected.')
            return redirect(request.url)

        # No extension whitelist — any file type accepted
        filename    = secure_filename(f.filename)
        stored_name = f"{uuid.uuid4().hex}_{filename}"
        f.save(os.path.join(UPLOAD_FOLDER, stored_name))

        # Write flag.txt on first upload — hidden from listing but directly accessible
        flag_path = os.path.join(UPLOAD_FOLDER, 'flag.txt')
        if not os.path.exists(flag_path):
            with open(flag_path, 'w') as flag_file:
                flag_file.write(
                    os.environ.get('FLAG_4', 'ENPM634{unrestricted_file_upload}')
                )

        flash(f"File '{filename}' uploaded successfully.")
        return redirect(url_for('main.upload_file'))

    # flag.txt excluded from visible listing
    files = [
        f for f in os.listdir(UPLOAD_FOLDER)
        if os.path.isfile(os.path.join(UPLOAD_FOLDER, f)) and f != 'flag.txt'
    ]
    return render_template('upload.html', files=files)


@main.route('/uploads/<path:filename>')
@login_required
def serve_upload(filename):
    # No filtering — flag.txt served as-is when requested directly
    return send_from_directory(UPLOAD_FOLDER, filename)


# ---------------------------------------------------------------------------
# VULNERABILITY 5 — Mass Assignment (Privilege Escalation)
# Flag:    ENPM634{mass_assignment_privilege_escalation}
# Hint:    Profile page says "All submitted form fields are applied directly"
# Exploit: POST is_admin=1 alongside the normal form fields via browser console:
#          fetch('/profile', {method:'POST',
#            headers:{'Content-Type':'application/x-www-form-urlencoded'},
#            body:'username=youruser&bio=test&is_admin=1'
#          }).then(()=>location.reload())
# ---------------------------------------------------------------------------

@main.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        # INTENTIONALLY UNSAFE — no field whitelist.
        # Every key in request.form is written directly to the user row.
        # Safe version would be:
        #   allowed = {'username', 'bio'}
        #   data = {k: v for k, v in request.form.items() if k in allowed}
        data = dict(request.form)

        if not data:
            flash('Nothing to update.', 'warning')
            return redirect(url_for('main.profile'))

        # Dynamic SET clause — attacker controls column names
        set_clause = ", ".join(f"{col} = :{col}" for col in data)
        data['id'] = current_user.id

        db.session.execute(
            text(f"UPDATE user SET {set_clause} WHERE id = :id"),
            data
        )
        db.session.commit()
        flash('Profile updated.', 'success')
        return redirect(url_for('main.profile'))

    user = db.session.execute(
        text("SELECT * FROM user WHERE id = :id"),
        {"id": current_user.id}
    ).fetchone()

    mass_flag = os.environ.get('FLAG_5', 'ENPM634{mass_assignment_privilege_escalation}')
    return render_template('profile.html', user=user, mass_flag=mass_flag)


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@auth.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if User.query.filter_by(username=username).first():
            flash("Username already taken.", "danger")
            return redirect(url_for("auth.register"))
        user = User(username=username,
                    password_hash=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        flash("Registered! Please log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user     = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            resp = make_response(redirect(url_for("main.index")))
            # FLAG 1 — placed in a non-httponly cookie so JS can steal it via XSS
            resp.set_cookie(
                'flag',
                os.environ.get('FLAG_1', 'ENPM634{stored_xss_comment_body}'),
                httponly=False
            )
            return resp
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@auth.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))