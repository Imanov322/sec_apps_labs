import os
import base64
import exifread
from PIL import Image

IMAGES = [
    "Activation.png",
    "Brain-Channel.png",
    "Brain.png",
    "Chemicals.png",
    "Dopamine.png",
    "Music.png"
]

def get_tag_value(tags, tag_name):
    if tag_name in tags:
        return str(tags[tag_name])
    return ""

def decode_base64(value):
    try:
        return base64.b64decode(value).decode("utf-8")
    except:
        return ""

def is_secret_text(value):
    value = value.lower()
    keywords = ["recon:", "vuln:", "lateral:", "persist:", "exfil:", "cve", "mimikatz"]

    for keyword in keywords:
        if keyword in value:
            return True
    return False

def get_png_text(image_name):
    text_data = {}
    try:
        image = Image.open(image_name)

        for key in image.info:
            if key != "exif":
                text_data[key] = str(image.info[key])
    except:
        pass
    return text_data

def add_secret(secret_found, value):
    if value and value not in secret_found:
        secret_found.append(value)

def analyze_image(image_name):
    print("=" * 10)
    print("Image:", image_name)

    with open(image_name, "rb") as f:
        tags = exifread.process_file(f)

    gps_lat = get_tag_value(tags, "GPS GPSLatitude")
    gps_lon = get_tag_value(tags, "GPS GPSLongitude")
    date_original = get_tag_value(tags, "EXIF DateTimeOriginal")
    image_datetime = get_tag_value(tags, "Image DateTime")
    camera_make = get_tag_value(tags, "Image Make")
    camera_model = get_tag_value(tags, "Image Model")
    software = get_tag_value(tags, "Image Software")
    user_comment = get_tag_value(tags, "EXIF UserComment")
    image_description = get_tag_value(tags, "Image ImageDescription")
    maker_note = get_tag_value(tags, "EXIF MakerNote")
    copyright_value = get_tag_value(tags, "Image Copyright")

    created_time = os.path.getctime(image_name)
    modified_time = os.path.getmtime(image_name)
    png_text = get_png_text(image_name)

    print("Camera:", (camera_make + " " + camera_model).strip())
    print("DateTimeOriginal:", date_original)
    print("Image DateTime:", image_datetime)
    print("GPS:", gps_lat, gps_lon)
    print("Software:", software)
    print("Created Time:", created_time)
    print("Modified Time:", modified_time)
    print("User Comment:", user_comment)
    print("Image Description:", image_description)
    print("PNG Text Data:")
    for key, value in png_text.items():
        print(f"{key}: {value}")
    print()

    secret_found = []
    risk_score = 0

    if gps_lat or gps_lon:
        risk_score += 5

    if software:
        risk_score += 5

    if date_original:
        risk_score += 5

    fields = [
        user_comment,
        image_description,
        software,
    ]

    for value in fields:
        if value:
            if is_secret_text(value):
                add_secret(secret_found, value)

            decoded = decode_base64(value)
            if decoded and is_secret_text(decoded):
                add_secret(secret_found, decoded)

    for key in png_text:
        value = png_text[key]

        if is_secret_text(value):
            add_secret(secret_found, value)

        decoded = decode_base64(value)
        if decoded and is_secret_text(decoded):
            add_secret(secret_found, decoded)

    if secret_found:
        risk_score += 10

    print("Secrets Found:")
    if secret_found:
        for secret in secret_found:
            print("-", secret)
    else:
        print("None")

    print()
    print("Risk Score:", risk_score)
    print()

def main():
    for image_name in IMAGES:
        if os.path.exists(image_name):
            analyze_image(image_name)
        else:
            print("File not found:", image_name)

if __name__ == "__main__":
    main()