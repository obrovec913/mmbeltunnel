import asyncio
import concurrent.futures
import os
import asyncpg
import random
import time
import matplotlib.pyplot as plt

# Настройки подключения (задаются через переменные окружения)
DATABASE_URL_TUNNEL = os.environ.get(
    "DATABASE_URL_TUNNEL", "postgresql://postgres:postgres@127.0.0.1:7781/mydb")
DATABASE_URL_DIRECT = os.environ.get(
    "DATABASE_URL_DIRECT", "postgresql://postgres:postgres@127.0.0.1:5432/mydb")
QUERY = "SELECT * FROM users"

def fetch_data_sync(db_url):
    """Синхронный вызов для выполнения асинхронного запроса."""
    return asyncio.run(fetch_data(db_url))

async def fetch_data(db_url):
    """Создаёт подключение и выполняет запрос."""
    await asyncio.sleep(random.uniform(0.8, 1.6))  # Случайная задержка между подключениями
    
    try:
        conn = await asyncpg.connect(db_url)

        start = time.perf_counter()
        rows = await conn.fetch(QUERY)
        end = time.perf_counter()
        label = "tunnel" if db_url == DATABASE_URL_TUNNEL else "direct"
        print(f"[{label}] Получено {len(rows)} записей за {end - start:.2f} сек.")
        return end - start
    finally:
        await conn.close()

def measure_performance(db_url, num_connections):
    """Измеряет время выполнения запросов для указанного URL."""
    with concurrent.futures.ThreadPoolExecutor() as executor:
        results = list(executor.map(lambda _: fetch_data_sync(db_url), range(num_connections)))
    return results

def plot_results(tunnel_times, direct_times):
    """Построение графика сравнения."""
    plt.figure(figsize=(10, 6))
    plt.plot(tunnel_times, label="Через туннель", marker='o')
    plt.plot(direct_times, label="Прямое подключение", marker='x')
    plt.xlabel("Номер подключения")
    plt.ylabel("Время (сек)")
    plt.title("Сравнение времени выполнения запросов")
    plt.legend()
    plt.grid()
    plt.savefig("performance_comparison2.png")
    print("График сохранён как 'performance_comparison.png'.")

def main():
    # Генерируем случайное количество подключений (60-80)
    num_connections = random.randint(1500, 2000)
    print(f"Создаём {num_connections} подключений...")

    print("Измерение времени для подключения через туннель...")
    tunnel_times = measure_performance(DATABASE_URL_TUNNEL, num_connections)

    print("Измерение времени для прямого подключения...")
    direct_times = measure_performance(DATABASE_URL_DIRECT, num_connections)

    print("Построение графика...")
    plot_results(tunnel_times, direct_times)

if __name__ == "__main__":
    main()
