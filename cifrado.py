from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import binascii, base64, sys


def input_to_bytes(prompt: str) -> bytes:
    s = input(prompt).strip()
    if s.lower().startswith("0x"):
        return binascii.unhexlify(s[2:])
    return s.encode()



def des(texto: bytes):
    largo_clave_DES = 8
    largo_iv_DES = 8
    key = input_to_bytes("Ingrese Key para DES (8 bytes) ")
    iv  = input_to_bytes("Ingrese IV para DES (8 bytes con 0x")

    
    if len(key) < largo_clave_DES:
        key += get_random_bytes(largo_clave_DES - len(key))
        print("clave ajustada - agregando bytes")
    elif len(key) > largo_clave_DES:
        print("clave truncada")
        key = key[:largo_clave_DES]

    print(f"DES Key final (hex): {binascii.hexlify(key).decode()}")

    
    if len(iv) != largo_iv_DES:
        print("Error - El iv debe tener 8 bytes")
        sys.exit(1)

    cipher = DES.new(key, DES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(texto, DES.block_size))

    print("\nDES Cifrado (Base64):", base64.b64encode(ciphertext).decode())

    decipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted = unpad(decipher.decrypt(ciphertext), DES.block_size)

    print("DES Descifrado:", decrypted.decode(errors="ignore"))



def triple_des(texto: bytes):
    largo_clave_3DES = 24
    largo_iv_3DES = 8
    key = input_to_bytes("Ingrese Key para 3DES (24 bytes): ")
    iv  = input_to_bytes("Ingrese IV para 3DES (8 bytes con 0x): ")

   
    if len(key) < largo_clave_3DES:
        key += get_random_bytes(largo_clave_3DES - len(key))
        print("clave ajustada - agregando bytes")
    elif len(key) > largo_clave_3DES:
        print("clave truncada")
        key = key[:largo_clave_3DES]

    print(f"3DES Key final (hex): {binascii.hexlify(key).decode()}")

    if len(iv) != largo_iv_3DES:
        print(" Error - El iv debe tener 8 bytes")
        sys.exit(1)


    try:
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
    except ValueError:
        print(" La clave no es válida para 3DES (debe tener paridad correcta).")
        print("Ajustando paridad")
        key = DES3.adjust_key_parity(key)
        cipher = DES3.new(key, DES3.MODE_CBC, iv)

    ciphertext = cipher.encrypt(pad(texto, DES3.block_size))

    print("\n3DES Cifrado (Base64):", base64.b64encode(ciphertext).decode())

    decipher = DES3.new(key, DES3.MODE_CBC, iv)
    decrypted = unpad(decipher.decrypt(ciphertext), DES3.block_size)

    print("3DES Descifrado:", decrypted.decode(errors="ignore"))



def aes256(texto: bytes):
    largo_clave_AES = 32
    largo_iv_AES = 16
    key = input_to_bytes("Ingrese Key para AES-256 (32 bytes) ")
    iv  = input_to_bytes("Ingrese IV para AES-256 (16 bytes con 0x) ")

   
    if len(key) < largo_clave_AES:
        key += get_random_bytes(largo_clave_AES - len(key))
        print("clave ajustada - agregando bytes")
    elif len(key) > largo_clave_AES:
        key = key[:largo_clave_AES]
        print("clave truncada")

    print(f"AES-256 key final en hexadecimal: {binascii.hexlify(key).decode()}")

    if len(iv) != largo_iv_AES:
        print("Error - El IV debe tener 16 bytes exactos.")
        sys.exit(1)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(texto, AES.block_size))

    print("\nAES-256 Cifrado (Base64):", base64.b64encode(ciphertext).decode())

    decipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(decipher.decrypt(ciphertext), AES.block_size)

    print("AES-256 Descifrado:", decrypted.decode(errors="ignore"))




def main():

    while True:
        print("\n MENU DE CIFRADO")
        print("1. DES")
        print("2. 3DES")
        print("3. AES-256")
        print("0. Salir")
        opcion = input("Seleccione una opcion: ").strip()

        if opcion == "0":
            break

        texto = input("\nTexto a cifrar: ").encode("utf-8")

        if opcion == "1":
            des(texto)
        elif opcion == "2":
            triple_des(texto)
        elif opcion == "3":
            aes256(texto)
        else:
            print(" opcion no valida")



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\ncifrado interrumpido")
        sys.exit(0)



