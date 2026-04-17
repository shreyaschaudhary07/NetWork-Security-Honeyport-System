import logging
import requests
import time

def get_logger(name):
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        
        ch = logging.StreamHandler()
        ch.setFormatter(formatter)
        logger.addHandler(ch)
    return logger

logger = get_logger(__name__)

# Very simple unauthenticated IP API caching
_IP_CACHE = {}

def get_geolocation(ip_address):
    """
    Look up the geolocation of an IP address using ip-api.com.
    Note: Free tier is limited to 45 requests per minute.
    """
    if ip_address in _IP_CACHE:
        return _IP_CACHE[ip_address]
        
    if ip_address == 'unknown' or ip_address.startswith('127.') or ip_address.startswith('192.168.') or ip_address.startswith('10.'):
        return {"country": "Private/Local", "city": "N/A", "lat": 0.0, "lon": 0.0}

    url = f"http://ip-api.com/json/{ip_address}?fields=status,message,country,city,lat,lon"
    
    try:
        # Prevent hitting rate limits aggressively
        time.sleep(0.5)
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        data = response.json()
        
        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "lat": data.get("lat", 0.0),
                "lon": data.get("lon", 0.0),
            }
        else:
            result = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0}
            logger.warning(f"Failed to geolocate {ip_address}: {data.get('message')}")
            
    except requests.RequestException as e:
        logger.error(f"Error during geolocation for {ip_address}: {e}")
        result = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0}
        
    _IP_CACHE[ip_address] = result
    return result
