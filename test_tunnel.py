import asyncio
import os
import random
import time
import matplotlib.pyplot as plt
import asyncpg

# Настройки подключения (задаются через переменные окружения)
DATABASE_URL_TUNNEL = os.environ.get(
    "DATABASE_URL_TUNNEL", "postgresql://postgres:postgres@127.0.0.1:7781/mydb")
DATABASE_URL_DIRECT = os.environ.get(
    "DATABASE_URL_DIRECT", "postgresql://postgres:postgres@127.0.0.1:5432/mydb")
QUERY = "SELECT * FROM users"

async def create_connections(db_url, num_connections):
    """Создаёт несколько подключений к базе данных с обработкой ошибок."""
    connections = []
    for _ in range(num_connections):
        await asyncio.sleep(random.uniform(0.1, 0.5))  # Случайная задержка между подключениями
        while True:
            try:
                conn = await asyncpg.connect(db_url)
                connections.append(conn)
                break
            except Exception as e:
                print(f"Ошибка подключения: {e}. Повторная попытка...")
                await asyncio.sleep(1)
    return connections

async def close_connections(connections):
    """Закрывает все подключения."""
    for conn in connections:
        await conn.close()

async def fetch_data(conn):
    """Выполняет запрос на существующем подключении."""
    try:
        start = time.perf_counter()
        rows = await conn.fetch(QUERY)
        end = time.perf_counter()
        print(f"[Запрос] Получено {len(rows)} записей за {end - start:.2f} сек.")
        return end - start
    except Exception as e:
        print(f"Ошибка выполнения запроса: {e}")
        return None

async def measure_performance(db_url, num_connections):
    """Измеряет время выполнения запросов для указанного URL."""
    connections = await create_connections(db_url, num_connections)
    print(f"Создано {num_connections} подключений.")

    query_times = await asyncio.gather(
        *(fetch_data(conn) for conn in connections)
    )

    await close_connections(connections)

    # Фильтруем None (ошибочные запросы)
    return [time for time in query_times if time is not None]

def plot_results(tunnel_times, direct_times, num_connections):
    """Построение графика сравнения."""
    plt.figure(figsize=(12, 7))
    plt.plot(range(1, len(tunnel_times) + 1), tunnel_times, label=f"Через туннель ({num_connections} подключений)", marker='o')
    plt.plot(range(1, len(direct_times) + 1), direct_times, label=f"Прямое подключение ({num_connections} подключений)", marker='x')
    plt.xlabel("Номер подключения")
    plt.ylabel("Время (сек)")
    plt.title("Сравнение времени выполнения запросов")
    plt.legend()
    plt.grid()
    plt.savefig("performance_comparison4.png")
    print("График сохранён как 'performance_comparison.png'.")

async def main():
    # Генерируем случайное количество подключений 
    num_connections = random.randint(1060, 2180)
    print(f"Создаём {num_connections} подключений...")

    print("Измерение времени для подключения через туннель...")
    tunnel_times = await measure_performance(DATABASE_URL_TUNNEL, num_connections)

    print("Измерение времени для прямого подключения...")
    direct_times = await measure_performance(DATABASE_URL_DIRECT, num_connections)

    print("Построение графика...")
    plot_results(tunnel_times, direct_times, num_connections)

if __name__ == "__main__":
    asyncio.run(main())
