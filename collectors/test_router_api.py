8
import configparser
import routeros_api

CONFIG = "/opt/nustech-logserver/config/router.ini"

config = configparser.ConfigParser()
config.read(CONFIG)

router = config["router"]

pool = None

try:
    pool = routeros_api.RouterOsApiPool(
        host=router["host"],
        username=router["username"],
        password=router["password"],
        port=config.getint("router", "port"),
        use_ssl=config.getboolean("router", "use_ssl"),
        plaintext_login=config.getboolean("router", "plaintext_login"),
     )

    api = pool.get_api()

    identity = api.get_resource("/system/identity").get()
    active = api.get_resource("/ppp/active").get()
    secrets = api.get_resource("/ppp/secret").get()

    print("API CONNECTION: SUCCESS")
    print("Router identity:", identity[0].get("name"))
    print("Active PPPoE sessions:", len(active))
    print("Configured PPPoE accounts:", len(secrets))

except Exception as error:
    print("API CONNECTION: FAILED")
    print(type(error).__name__ + ":", error)

finally:
    if pool:
        pool.disconnect()
