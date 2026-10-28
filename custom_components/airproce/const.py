"""AirProce configuration and device capabilities."""

from homeassistant.const import Platform

DOMAIN = "airproce"
PLATFORMS = (Platform.FAN, Platform.SENSOR, Platform.SWITCH, Platform.SELECT, Platform.BUTTON)

CONF_CONNECTION_MODE = "connection_mode"
MODE_CLOUD = "cloud"
MODE_LOCAL = "local"
CONFIG_KEY_TOKEN = "token"
CONF_AUTH_METHOD = "auth_method"
AUTH_SMS = "sms"
AUTH_PASSWORD = "password"
AUTH_EMAIL = "email"
CONF_ACCOUNT = "account"
CONF_PASSWORD = "password"
CONF_PHONE = "phone_number"
CONF_EMAIL = "email"
CONF_COUNTRY = "country"
CONF_DEVICE_NAME = "device_name"
CONF_DEVICE_MODEL = "device_model"
CONF_DEVICE_ID = "device_id"
CONF_USR_HOST = "usr_host"
CONF_USR_WEB_PORT = "usr_web_port"
CONF_USR_USERNAME = "usr_username"
CONF_USR_PASSWORD = "usr_password"
CONF_HA_HOST = "ha_host"
CONF_LISTEN_PORT = "listen_port"
CONF_AUTO_PROVISION = "auto_provision"
CONF_WATCHDOG_SILENCE = "watchdog_silence"
CONF_WATCHDOG_TIMEOUT = "watchdog_timeout"

DEFAULT_COUNTRY = "中国,大陆"
DEFAULT_LANG = "zh-Hans"
DEFAULT_DEVICE_NAME = "AirProce Air Purifier"
DEFAULT_DEVICE_MODEL = "AI-600"
DEFAULT_USR_WEB_PORT = 80
DEFAULT_USR_USERNAME = "admin"
DEFAULT_USR_PASSWORD = "admin"
DEFAULT_LISTEN_HOST = "0.0.0.0"
DEFAULT_LISTEN_PORT = 9001
DEFAULT_WATCHDOG_SILENCE = 45.0
DEFAULT_WATCHDOG_TIMEOUT = 5.0

SERIES_AI = "AI"
SERIES_AC = "AC"
SERIES_CV = "CV"
SERIES_AH = "AH"
SERIES_AX = "AX"
SERIES_S = "S"
SERIES_BY_TYPE = {1: SERIES_AI, 2: SERIES_AC, 3: SERIES_CV, 4: SERIES_AH, 5: SERIES_AX, 6: SERIES_S, 10: SERIES_S}
SERIES_MAX_RANK = {SERIES_AI: 6, SERIES_S: 6, SERIES_AC: 5, SERIES_CV: 3, SERIES_AX: 4, SERIES_AH: 6}
AC_FRESH_AIR_RATIOS = {"0%": 1, "25%": 8, "50%": 10, "75%": 18, "100%": 20}
AC_EXT1_TO_RATIO = {value: key for key, value in AC_FRESH_AIR_RATIOS.items()}
S_DISPLAY_MODES = {"pm25_only": 1, "hcho_only": 2, "alternating": 3}
S_FRAGRANCE_LEVELS = {"off": 0, "1": 1, "2": 2, "3": 3}
S_FRAGRANCE_DURATIONS = ("30", "60", "90", "120", "150", "180", "210", "240")
