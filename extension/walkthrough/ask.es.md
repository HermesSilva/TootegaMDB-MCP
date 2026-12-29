## Pregunte sobre sus datos

Abra el chat en **modo agente**. Las herramientas de **Tootega Multi-Database MCP** están disponibles
en cuanto guarda una conexión. Pruebe:

- *"Lista mis conexiones de base de datos."*
- *"Describe la tabla `orders` y sus claves foráneas."*
- *"¿Qué clientes hicieron más de 10 pedidos el mes pasado?"*

El agente explora el esquema con `list_tables` y `describe_table`, y después escribe y ejecuta el SQL.
En las conexiones de solo lectura solo puede leer: los cambios necesitan una conexión con la escritura permitida.

![La pantalla de conexiones](../media/screenshot-dark-en.png)
