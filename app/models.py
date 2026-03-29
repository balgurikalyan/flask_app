import os
from datetime import datetime
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from . import db, login_manager


# Tell Flask-Login how to reload a user from the session
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


class User(UserMixin, db.Model):
    __tablename__ = 'user'
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin      = db.Column(db.Boolean, default=False, nullable=False)  # ← needed for BAC vuln

    pastes   = db.relationship('Paste',   backref='author', lazy=True)
    comments = db.relationship('Comment', backref='author', lazy=True)
    bio = db.Column(db.String(500), default='')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'


class Paste(db.Model):
    __tablename__ = 'paste'
    id         = db.Column(db.Integer, primary_key=True)
    title      = db.Column(db.String(200), nullable=False)
    body       = db.Column(db.Text, nullable=False)
    language   = db.Column(db.String(50), default='text')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id    = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    comments = db.relationship('Comment', backref='paste', lazy=True,
                                cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Paste {self.title}>'


class Comment(db.Model):
    """
    Stores raw unsanitised comment bodies — Stored XSS vector.
    body is rendered with |safe in paste_detail.html.
    """
    __tablename__ = 'comment'
    id         = db.Column(db.Integer, primary_key=True)
    body       = db.Column(db.Text, nullable=False)       # raw HTML — intentional XSS
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    paste_id   = db.Column(db.Integer, db.ForeignKey('paste.id'), nullable=False)
    author_id  = db.Column(db.Integer, db.ForeignKey('user.id'),  nullable=False)

    def __repr__(self):
        return f'<Comment {self.id}>'


class Flag(db.Model):
    """Secret flags revealed when vulnerabilities are successfully exploited."""
    __tablename__ = 'flag'
    id    = db.Column(db.Integer, primary_key=True)
    name  = db.Column(db.String(100), nullable=False, unique=True)
    value = db.Column(db.String(200), nullable=False)

    def __repr__(self):
        return f'<Flag {self.name}>'