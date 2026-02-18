import os
import base64
import hashlib
import json
import io
import tempfile
import numpy as np
import cv2
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from scipy.io.wavfile import write, read

# --- CONFIGURATION ---
app = Flask(__name__)
CORS(app)  # Allow Flutter to access this API from anywhere

# --- HELPER: CRYPTOGRAPHY ---
def generate_key(keyword):
    """Generates a URL-safe key from a keyword."""
    key = hashlib.sha256(keyword.encode()).digest()
    return base64.urlsafe_b64encode(key)

def process_text_logic(text, keyword, mode='encrypt'):
    """Encrypts or Decrypts text using Fernet."""
    try:
        key = generate_key(keyword)
        fernet = Fernet(key)
        if mode == 'encrypt':
            return fernet.encrypt(text.encode()).decode()
        else:
            return fernet.decrypt(text.encode()).decode()
    except InvalidToken:
        raise ValueError("Invalid keyword or corrupt data.")
    except Exception as e:
        raise ValueError(f"Crypto Error: {str(e)}")

# --- HELPER: STEGANOGRAPHY (IMAGE) ---
def hide_text_logic(image_file, text, keyword):
    """Hides encrypted text inside an image."""
    img = Image.open(image_file).convert("RGB")
    pixels = np.array(img)
    
    # Encrypt text first
    encrypted_text = process_text_logic(text, keyword, 'encrypt')
    
    # Convert to binary
    delimiter = '1111111111111110'
    binary_text = ''.join(format(ord(c), '08b') for c in encrypted_text) + delimiter
    
    if len(binary_text) > pixels.size:
        raise ValueError("Text is too large for this image.")
        
    # Embed bits
    flat_pixels = pixels.flatten()
    for i in range(len(binary_text)):
        flat_pixels[i] = (flat_pixels[i] & 0xFE) | int(binary_text[i])
        
    pixels = flat_pixels.reshape(img.size[1], img.size[0], 3)
    
    # Save to buffer
    output = io.BytesIO()
    Image.fromarray(pixels).save(output, format='PNG')
    output.seek(0)
    return output

def reveal_text_logic(image_file, keyword):
    """Extracts hidden text from an image."""
    img = Image.open(image_file).convert("RGB")
    pixels = np.array(img).flatten()

    binary_data = ''
    delimiter = '1111111111111110'
    
    for pixel_value in pixels:
        binary_data += str(pixel_value & 1)
        if binary_data.endswith(delimiter):
            break
    else:
        raise ValueError("No hidden message found.")

    binary_str = binary_data[:-len(delimiter)]
    # Convert bits back to bytes
    encrypted_text = bytearray(int(binary_str[i:i+8], 2) for i in range(0, len(binary_str), 8))
    
    return process_text_logic(encrypted_text.decode(errors='ignore'), keyword, 'decrypt')

# --- HELPER: AUDIO SPECTROGRAM ---
def image_to_audio_logic(image_file):
    """Converts Image -> WAV Audio."""
    with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tmp:
        image_file.save(tmp.name)
        tmp_path = tmp.name

    try:
        img = cv2.imread(tmp_path)
        if img is None: raise ValueError("Invalid image format")
            
        shape = img.shape
        flat_img = img.flatten().astype(np.float32)
        
        # Normalize 0-255 -> -1.0 to 1.0
        normalized = (flat_img / 255.0) * 2 - 1
        audio_data = np.int16(normalized * 32767)

        buffer = io.BytesIO()
        write(buffer, 44100, audio_data)
        buffer.seek(0)
        return buffer, shape
    finally:
        if os.path.exists(tmp_path): os.remove(tmp_path)

def audio_to_image_logic(audio_file, shape):
    """Converts WAV Audio -> Image."""
    with tempfile.NamedTemporaryFile(suffix='.wav', delete=False) as tmp:
        audio_file.save(tmp.name)
        tmp_path = tmp.name

    try:
        sample_rate, audio_data = read(tmp_path)
        
        # Normalize -1.0/1.0 -> 0-255
        normalized = audio_data.astype(np.float32) / 32767
        pixel_values = ((normalized + 1) / 2 * 255).astype(np.uint8)
        
        # Reshape
        expected_size = np.prod(shape)
        pixel_values = pixel_values[:expected_size]
        recovered_img = pixel_values.reshape(shape)

        is_success, buffer = cv2.imencode(".png", recovered_img)
        if not is_success: raise ValueError("Image encoding failed")
            
        return io.BytesIO(buffer)
    finally:
        if os.path.exists(tmp_path): os.remove(tmp_path)

# --- API ROUTES ---

@app.route('/api/text', methods=['POST'])
def handle_text():
    try:
        data = request.json
        result = process_text_logic(data['text'], data['keyword'], data['mode'])
        return jsonify({"status": "success", "result": result})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/stego/hide', methods=['POST'])
def handle_stego_hide():
    try:
        file = request.files['file']
        text = request.form['text']
        keyword = request.form['keyword']
        
        output = hide_text_logic(file, text, keyword)
        return send_file(output, mimetype='image/png', as_attachment=True, download_name='ghost_secret.png')
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/stego/reveal', methods=['POST'])
def handle_stego_reveal():
    try:
        file = request.files['file']
        keyword = request.form['keyword']
        
        result = reveal_text_logic(file, keyword)
        return jsonify({"status": "success", "result": result})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/audio/encode', methods=['POST'])
def handle_audio_encode():
    try:
        file = request.files['file']
        audio_io, shape = image_to_audio_logic(file)
        
        # Send shape as string "100,100,3" in headers
        shape_str = ",".join(map(str, shape))
        
        return send_file(
            audio_io,
            mimetype="audio/wav",
            as_attachment=True,
            download_name="ghost_audio.wav"
        ), 200, {'X-Shape-Code': shape_str}
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/audio/decode', methods=['POST'])
def handle_audio_decode():
    try:
        file = request.files['file']
        shape_str = request.form.get('shape_code')
        
        if not shape_str: return jsonify({"status": "error", "message": "Missing shape_code"}), 400
        
        shape = tuple(map(int, shape_str.split(',')))
        image_io = audio_to_image_logic(file, shape)
        
        return send_file(image_io, mimetype="image/png", as_attachment=True, download_name="recovered.png")
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)