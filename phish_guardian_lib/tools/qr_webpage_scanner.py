import cv2
from pyzbar.pyzbar import decode
import requests
from bs4 import BeautifulSoup
import numpy as np

def scan_webpage_for_qr(html_content, screenshot_path):
    findings = []

    # 1. Scan screenshot
    img = cv2.imread(screenshot_path)
    if img is not None:
        decoded = decode(img)
        for obj in decoded:
            findings.append(obj.data.decode("utf-8"))

    # 2. Scan <img> tags
    soup = BeautifulSoup(html_content, "html.parser")
    img_tags = soup.find_all("img")

    for tag in img_tags:
        src = tag.get("src")
        if src and src.startswith("http"):
            try:
                response = requests.get(src, timeout=5)
                image_array = np.asarray(bytearray(response.content), dtype=np.uint8)
                image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
                decoded = decode(image)
                for obj in decoded:
                    findings.append(obj.data.decode("utf-8"))
            except:
                pass

    return list(set(findings))