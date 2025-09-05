import shodan 
from collections import Counter, defaultdict
import csv

# ==========================
# CONFIGURACIÓN
# ==========================
API_KEY = "7bVpKPwstQSvT1bO9dKDcwq9BlHPwEMm"   #  API Key válida
FILTRO_SHODAN = 'country:"Jalapa"'   
ARCHIVO_CSV = "resultados_shodan.csv"

# Datos personales
CARNET = "1990-20-19580"
NOMBRE = "Marlon Eduardo Yax Serech"
CURSO = "Seguridad y Auditoria de Sistemas"
SECCION = "B"

# ==========================
# SCRIPT
# ==========================
def main():
    api = shodan.Shodan(API_KEY)

    # Diccionario: IP -> {org, pais, [puertos]}
    datos_ips = defaultdict(lambda: {"org": "N/A", "pais": "N/A", "puertos": set()})

    try:
        # Realizar búsqueda con filtro
        print(f"=== Consulta en Shodan con filtro: {FILTRO_SHODAN} ===")
        resultados = api.search(FILTRO_SHODAN)

        for resultado in resultados["matches"]:
            ip = resultado["ip_str"]
            org = resultado.get("org", "N/A")
            pais = resultado.get("location", {}).get("country_name", "N/A")
            puerto = resultado.get("port", "N/A")

            datos_ips[ip]["org"] = org
            datos_ips[ip]["pais"] = pais
            datos_ips[ip]["puertos"].add(puerto)

        # ==========================
        # Mostrar resultados en consola
        # ==========================
        with open(ARCHIVO_CSV, mode="w", newline="", encoding="utf-8") as archivo:
            writer = csv.writer(archivo)
            writer.writerow(["IP", "Organización", "País", "Puertos abiertos"])

            for ip, info in datos_ips.items():
                puertos_str = ",".join(str(p) for p in sorted(info["puertos"]))
                print(f"\n=== Información de {ip} ===")
                print(f"Organización: {info['org']}")
                print(f"País: {info['pais']}")
                print(f"Puertos abiertos: {puertos_str}")

                writer.writerow([ip, info["org"], info["pais"], puertos_str])

        # ==========================
        # RESUMEN
        # ==========================
        print("\n=== RESUMEN ===")
        print(f"Total de direcciones IP identificadas: {len(datos_ips)}")

        # Conteo de IPs por puerto
        conteo_puertos = Counter()
        for info in datos_ips.values():
            for puerto in info["puertos"]:
                conteo_puertos[puerto] += 1

        for puerto, total in conteo_puertos.items():
            print(f"Puerto {puerto}: {total} IPs")

    except shodan.APIError as e:
        print(f"Error en la API de Shodan: {e}")

    # ==========================
    # DATOS ACADÉMICOS
    # ==========================
    print("\n=== DATOS DEL ESTUDIANTE ===")
    print(f"Carnet: {CARNET}")
    print(f"Nombre: {NOMBRE}")
    print(f"Curso: {CURSO}")
    print(f"Sección: {SECCION}")

    print(f"\n Resultados guardados en: {ARCHIVO_CSV}")


if __name__ == "__main__":
    main()
