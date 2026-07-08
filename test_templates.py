from flask import Flask, render_template
import os

app = Flask(__name__)
app.secret_key = 'test-key'

print(f"Template folder: {app.template_folder}")
print(f"Template folder exists: {os.path.exists(app.template_folder)}")

@app.route('/')
def home():
    return '<h1>Home Page Works!</h1>'

@app.route('/test-template')
def test_template():
    return render_template('simple.html')

@app.route('/test-html')
def test_html():
    return '<h1>HTML Direct Works!</h1>'

if __name__ == '__main__':
    app.run(debug=True, port=5002)