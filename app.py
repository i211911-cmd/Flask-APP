from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
import os

# ==============================================================================
# 1. INITIAL APP CONFIGURATION
# ==============================================================================
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'a_very_secret_key_that_should_be_in_an_env_var')
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///firstapp.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'


# ==============================================================================
# 2. DATABASE MODELS (User and Contact)
# ==============================================================================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False)

class Contact(db.Model):
    sno = db.Column(db.Integer, primary_key=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(200), nullable=False)

    def __repr__(self):
        return f"Contact('{self.fname}', '{self.email}')"


# ==============================================================================
# 3. FORMS (Input Validation, CSRF Protection)
# ==============================================================================
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password', message='Passwords must match')])
    submit = SubmitField('Sign Up')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ContactForm(FlaskForm):
    fname = StringField('First Name', validators=[DataRequired(), Length(min=1, max=100)])
    lname = StringField('Last Name', validators=[DataRequired(), Length(min=1, max=100)])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=200)])
    submit = SubmitField('Submit')


# ==============================================================================
# 4. ROUTES (Authentication and CRUD)
# ==============================================================================
@app.route("/register", methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    form = RegistrationForm()
    if form.validate_on_submit():
        hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user = User(username=form.username.data, email=form.email.data, password=hashed_password)
        db.session.add(user)
        try:
            db.session.commit()
            flash('Your account has been created! You can now log in.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash('Registration failed. Username or email might already exist.', 'danger')
            app.logger.error(f"Registration error: {e}")
    return render_template('register.html', title='Register', form=form)

@app.route("/login", methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            login_user(user)
            flash('Login successful!', 'success')
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('home'))
        else:
            flash('Login Unsuccessful. Please check email and password.', 'danger')
    return render_template('login.html', title='Login', form=form)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route("/")
@app.route("/home")
@login_required
def home():
    all_contacts = Contact.query.all()
    return render_template('index.html', allpeople=all_contacts)

@app.route('/contact', methods=['GET', 'POST'])
@login_required
def add_contact():
    form = ContactForm()
    if form.validate_on_submit():
        entry = Contact(fname=form.fname.data, lname=form.lname.data, email=form.email.data)
        db.session.add(entry)
        db.session.commit()
        flash('Contact added successfully!', 'success')
        return redirect(url_for('home'))
    return render_template('contact.html', form=form)

@app.route('/update/<int:sno>', methods=['GET', 'POST'])
@login_required
def update(sno):
    contact_to_update = Contact.query.get_or_404(sno)
    form = ContactForm()
    if form.validate_on_submit():
        contact_to_update.fname = form.fname.data
        contact_to_update.lname = form.lname.data
        contact_to_update.email = form.email.data
        db.session.commit()
        flash('Contact has been updated!', 'success')
        return redirect(url_for('home'))
    elif request.method == 'GET':
        form.fname.data = contact_to_update.fname
        form.lname.data = contact_to_update.lname
        form.email.data = contact_to_update.email
    return render_template('update.html', form=form, contact=contact_to_update)

@app.route('/delete/<int:sno>')
@login_required
def delete(sno):
    contact_to_delete = Contact.query.get_or_404(sno)
    db.session.delete(contact_to_delete)
    db.session.commit()
    flash('Contact has been deleted!', 'success')
    return redirect(url_for('home'))


# ==============================================================================
# 5. SECURE ERROR HANDLING
# ==============================================================================
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    app.logger.error(f"Internal Server Error: {e}")
    db.session.rollback()
    return render_template('500.html'), 500


# ==============================================================================
# 6. APP EXECUTION
# ==============================================================================
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=False, host='0.0.0.0')