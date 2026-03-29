PasteBoard
ENPM634 — Midterm Group Project - Part 1

Overview
PasteBoard is a deliberately vulnerable web application built for the ENPM634 penetration testing course. It is a note and paste sharing platform where users can register, log in, create pastes, leave comments on each other's pastes, upload files, and manage their profile. The application has five intentional security vulnerabilities, each one tied to a real feature, and each one reveals a unique flag when successfully exploited.
The goal of this project is to demonstrate how common vulnerabilities are introduced in real web applications through small mistakes like skipping input validation, forgetting an ownership check, or trusting form data without filtering it.

Tech Stack
Language	Python 3.12
Framework	Flask 3 with Flask-Login and Flask-SQLAlchemy
Database	SQLite (default) 
Port	80 (mapped from container port 5000)
Container	Docker with docker compose

Quickstart
Follow these steps to get the application running on your machine.
1.	Make sure Docker Desktop is open and the whale icon in the system tray is green.
2.	Clone or download the repository to your local machine.
3.	Open PowerShell and navigate to the project folder.
4.	Copy the example environment file:
cp .env.example .env
5.	Build and start the application:
docker compose up --build
6.	Open your browser and visit:
http://localhost
7.	Register an account and start exploring the application.

Note: The first building takes a few minutes because Docker needs to download the base image and install all Python packages. Subsequent starts are much faster.


File Structure
Dockerfile	Builds the Python container image
docker-compose.yml	Defines the app service, ports, volumes, and environment flags
.env.example	Template for environment variables — copy to .env before running
requirements.txt	Python package dependencies
app/__init__.py	App factory — creates Flask app and seeds the database on first run
app/models.py	SQLAlchemy models — User, Paste, Comment tables
app/routes.py	All URL routes — all features and vulnerabilities live here
app/templates/	Jinja2 HTML templates for every page

Features Added
These six features were built on top of the base template. Each one was designed to have a natural attack surface so that vulnerabilities could be embedded in a realistic and believable way.

1. Paste Creation
Users can create, view, and delete their own pastes from the home page. Each paste has a title, a body, and a language tag. The home page only shows pastes belonging to the currently logged-in user, which is an important part of making the IDOR vulnerability non-trivial.

2. Search
Users can search for pastes by title from the /search page. The search accepts free text and queries the database using a parameterized query. This feature exists to give the application a realistic query interface without an additional vulnerability attached to it.

3. Comments
Logged-in users can leave comments on any paste detail page. Comments are stored in the database and displayed when the paste is viewed. The comment input box includes a hint that basic HTML tags are supported, which is the entry point for the stored XSS vulnerability.

4. Admin Dashboard
The /admin route shows a dashboard with a full list of registered users, all pastes in the system, and a system key section. It is designed to look like an internal panel that should only be accessible to administrators, but the access control check is intentionally missing.

5. File Upload
Users can upload files from the /upload page. Files are stored on the server and can be downloaded by visiting /uploads/<filename> directly. The upload page accepts any file type with no restrictions, and a sensitive file is accessible via a direct URL that does not appear in the upload listing.

6. User Profile
Each user has a profile page at /profile where they can update their username and bio. The update form submits all field values directly to a raw SQL UPDATE statement with no column whitelist, which is the entry point for the mass assignment vulnerability.

Vulnerabilities Summary
Each vulnerability is embedded inside one of the features above. Full details with exploitation steps are in the Vulnerability Disclosure Document.

#	Vulnerability	Type	Flag
1	Stored XSS	Cross-Site Scripting	ENPM634{stored_xss_comment_body}
2	IDOR	Insecure Direct Obj Ref	ENPM634{idor_private_note_exposed}
3	Broken Access Control	Missing Role Check	ENPM634{broken_access_control_admin}
4	File Upload	Unrestricted Upload	ENPM634{unrestricted_file_upload}
5	Mass Assignment	Privilege Escalation	ENPM634{mass_assignment_privilege_escalation}

Useful Commands
Start app	docker compose up --build
Stop app	docker compose down
Reset database	docker compose down -v
View logs	docker compose logs -f
Open shell	docker compose exec app bash

Notes
•	The app/ directory is mounted as a volume so changes to Python files and templates take effect immediately without rebuilding.
•	A rebuild is only needed when you change requirements.txt or Dockerfile.
•	Running docker compose down -v deletes the database volume and reseeds everything on next start.
•	All five flags are set as environment variables FLAG_1 through FLAG_5 in docker-compose.yml.
•	The solves/ folder contains exploit scripts and a flags.txt file for the instructor to verify each vulnerability.


