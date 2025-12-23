from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.shortcuts import render

from .Algo.OTP import otp_encrypt, otp_decrypt
from .Algo.Substitution_Cipher import (
    substitution_encrypt,
    substitution_decrypt,
    sub_table,
)
from .Algo.Caesar_Cipher import caesar_encrypt, caesar_decrypt
from .Algo.vigenere import encrypt_vigenere, decrypt_vigenere
from .Algo.sha import simple_secure_hash
from .Algo.present import simple_present_encrypt_numeric, simple_present_decrypt_numeric
from .Algo.hill import hill_cipher, decrypt as hill_decrypt
from .Algo.des import simple_des_encrypt, simple_des_decrypt
from .Algo.ase import simple_aes_encrypt, simple_aes_decrypt
from .Algo.threeDes import simple_3des_encrypt, simple_3des_decrypt
import numpy as np


def home(request):
    return render(
        request, "home.html", {"algo": "", "text": "", "key": "", "result": ""}
    )


@csrf_exempt  # لو هتبعت AJAX بدون csrf token من JS
def process(request):
    if request.method != "POST":
        return JsonResponse({"result": "Invalid request"}, status=400)

    algo = request.POST.get("algo", "")
    action = request.POST.get("action", "")
    text = request.POST.get("text", "")
    key_input = request.POST.get("key", "")
    result = ""

    try:
        if algo == "otp":
            key = bytearray([ord(c) for c in key_input])
            if action == "encrypt":
                cipher_bytes = otp_encrypt(text, key)
                result = cipher_bytes.hex()
            else:
                cipher_bytes = bytearray.fromhex(text)
                result = otp_decrypt(cipher_bytes, key).decode("utf-8")

        elif algo == "sub":
            result = (
                substitution_encrypt(text, sub_table)
                if action == "encrypt"
                else substitution_decrypt(text, sub_table)
            )

        elif algo == "caesar":
            shift = int(key_input or 0)
            result = (
                caesar_encrypt(text, shift)
                if action == "encrypt"
                else caesar_decrypt(text, shift)
            )

        elif algo == "vigenere":
            result = (
                encrypt_vigenere(text, key_input)
                if action == "encrypt"
                else decrypt_vigenere(text, key_input)
            )

        elif algo == "simplehash":
            result = simple_secure_hash(text)

        elif algo == "present":
            result = (
                simple_present_encrypt_numeric(text, key_input)
                if action == "encrypt"
                else simple_present_decrypt_numeric(text, key_input)
            )

        elif algo == "hill":
            if len(text) != 3 or len(key_input) != 9:
                result = "Hill cipher requires 3-letter message and 9-letter key."
            else:
                if action == "encrypt":
                    result = "".join(hill_cipher(text.upper(), key_input.upper()))
                else:
                    cipher_vector = np.zeros((3, 1), dtype=int)
                    for i in range(3):
                        cipher_vector[i][0] = ord(text[i].upper()) % 65
                    hill_decrypt(cipher_vector)
                    result = "Check console for decrypted text"

        elif algo == "simpledes":
            result = (
                simple_des_encrypt(text, key_input)
                if action == "encrypt"
                else simple_des_decrypt(text, key_input)
            )

        elif algo == "simpleaes":
            result = (
                simple_aes_encrypt(text, key_input)
                if action == "encrypt"
                else simple_aes_decrypt(text, key_input)
            )

        elif algo == "simple3des":
            keys = key_input.split(",")
            if len(keys) != 3:
                result = "Please provide 3 keys separated by commas."
            else:
                key1, key2, key3 = keys
                result = (
                    simple_3des_encrypt(text, key1, key2, key3)
                    if action == "encrypt"
                    else simple_3des_decrypt(text, key1, key2, key3)
                )

        else:
            result = "Unknown algorithm"

    except Exception as e:
        result = f"Error: {str(e)}"

    return JsonResponse({"result": result})
