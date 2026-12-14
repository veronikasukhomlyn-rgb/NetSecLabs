
import requests

url = "http://localhost:8080"

response = requests.post(
    url + "/notes",
    json={"text": "My first note"}
)

print("POST:", response.status_code)
print(response.text)

note_id = response.json()["id"]

response = requests.get(url + "/notes/" + str(note_id))

print("\nGET:", response.status_code)
print(response.text)

response = requests.delete(url + "/notes/" + str(note_id))

print("\nDELETE:", response.status_code)

response = requests.get(url + "/notes/" + str(note_id))

print("\nGET after DELETE:", response.status_code)
