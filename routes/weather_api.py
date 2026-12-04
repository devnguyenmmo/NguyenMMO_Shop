# ============================================================
# WEATHER API CLASS
# ============================================================
# Class xử lý lấy dữ liệu thời tiết từ Open-Meteo API
# ============================================================

import requests


class WeatherAPI:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

    def get_location(self):
        """Lấy vị trí hiện tại từ IP"""
        try:
            response = self.session.get("http://ip-api.com/json/", timeout=5)
            data = response.json()
            if data.get("status") == "success":
                return {
                    'city': data.get("city", "Unknown"),
                    'lat': data.get("lat"),
                    'lon': data.get("lon")
                }
        except:
            pass
        return None

    def get_city_from_coords(self, lat, lon):
        """Lấy tên thành phố từ tọa độ"""
        try:
            url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lon}"
            response = self.session.get(url, timeout=5)
            data = response.json()
            address = data.get("address", {})
            city = (address.get("city") or address.get("town") or
                   address.get("village") or address.get("county", "Unknown"))
            return city
        except:
            return "Unknown"

    def get_weather_7_days(self, lat, lon):
        """Lấy dữ liệu thời tiết 7 ngày"""
        try:
            url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_sum,wind_speed_10m_max&timezone=auto"
            response = self.session.get(url, timeout=10)
            data = response.json()
            daily = data.get("daily", {})

            return {
                'dates': daily.get("time", []),
                'temp_max': daily.get("temperature_2m_max", []),
                'temp_min': daily.get("temperature_2m_min", []),
                'precipitation': daily.get("precipitation_sum", []),
                'wind': daily.get("wind_speed_10m_max", []),
                'codes': daily.get("weather_code", [])
            }
        except:
            return None

    def get_weather_24_hours(self, lat, lon, date):
        """Lấy dữ liệu thời tiết 24 giờ cho một ngày cụ thể"""
        try:
            url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&hourly=temperature_2m,weather_code,precipitation,wind_speed_10m&start_date={date}&end_date={date}&timezone=auto"
            response = self.session.get(url, timeout=10)
            data = response.json()
            hourly = data.get("hourly", {})

            return {
                'times': hourly.get("time", []),
                'temperatures': hourly.get("temperature_2m", []),
                'codes': hourly.get("weather_code", []),
                'precipitation': hourly.get("precipitation", []),
                'wind': hourly.get("wind_speed_10m", [])
            }
        except:
            return None

    @staticmethod
    def get_weather_icon(code):
        """Lấy icon thời tiết theo mã"""
        icons = {
            0: "☀️", 1: "🌤️", 2: "⛅", 3: "☁️",
            45: "🌫️", 48: "🌫️",
            51: "🌧️", 53: "🌧️", 55: "🌧️",
            61: "🌧️", 63: "🌧️", 65: "🌧️",
            71: "❄️", 73: "❄️", 75: "❄️",
            80: "🌦️", 81: "🌦️", 82: "⛈️",
            95: "⛈️", 96: "⛈️", 99: "⛈️",
        }
        return icons.get(code, "❓")

    @staticmethod
    def get_weather_name(code):
        """Lấy tên thời tiết theo mã"""
        names = {
            0: "Trời quang", 1: "Ít mây", 2: "Nhiều mây",
            3: "U ám", 45: "Sương mù", 48: "Sương mù đóng băng",
            51: "Mưa phùn nhẹ", 53: "Mưa phùn vừa", 55: "Mưa phùn nặng",
            61: "Mưa nhẹ", 63: "Mưa vừa", 65: "Mưa to",
            71: "Tuyết nhẹ", 73: "Tuyết vừa", 75: "Tuyết to",
            80: "Mưa rào nhẹ", 81: "Mưa rào vừa", 82: "Mưa rào nặng",
            95: "Giông", 96: "Giông kèm mưa đá", 99: "Giông kèm mưa đá",
        }
        return names.get(code, f"Mã {code}")

    def close(self):
        """Đóng session"""
        self.session.close()
