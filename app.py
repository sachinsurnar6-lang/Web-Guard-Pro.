from flask import Flask,request,jsonify
import pandas as pd
app=Flask(__name__)
@app.route('/predict',methods=['POST'])
def predict():
    url=request.json.get('url','')
    score=0
    if '@' in url: score+=30
    if url.startswith('http://'): score+=25
    if url.count('.')>3: score+=20
    return jsonify({'score':score,'risk':'HIGH' if score>50 else 'MEDIUM' if score>25 else 'LOW'})
app.run(debug=True)
