FraudShield AI - Corrected Project

SETUP (Windows / VS Code)
1. Extract this ZIP.
2. Open the extracted FraudShield-AI folder in VS Code.
3. Open Terminal in VS Code.
4. (Recommended) Create and activate a virtual environment:
   py -m venv venv
   .\venv\Scripts\Activate.ps1
5. Install dependencies:
   python -m pip install -r requirements.txt
6. Run the app:
   python app.py
7. Open http://127.0.0.1:5000

IMPORTANT DATABASE NOTE
This ZIP intentionally does not include fraudshield.db because it can contain your account and transaction records.
If you want to keep your existing records, copy your old fraudshield.db into this project's main FraudShield-AI folder before running app.py.
If you do not copy it, the app will create a new empty database automatically.

IMPORTANT MODEL NOTE
The trained model is included at model/fraud_detection_model.pkl. The PaySim training dataset is not included.

CHANGES
- Added a separate /reports page and report calculations.
- Corrected Transactions and Fraud Reports navigation links.
- Put script.js at static/js/script.js, matching base.html.
- Kept the Detect Fraud form and styling intact; only corrected its sidebar destination links.
- Excluded virtual environment, Git metadata, Python cache and local database.
