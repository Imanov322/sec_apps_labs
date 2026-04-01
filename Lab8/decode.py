#!/usr/bin/env python

from PIL import Image
import stepic

img = Image.open("profile_secret.png")

hidden_data = stepic.decode(img)

print("Extracted data:", hidden_data)
