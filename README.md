# DevSecOps
Security test GitLab CI pipeline

### Использование, все действия происходят в настройках проекта
1) Создаем аксес токен с правами: scan-token: read_repository, write_repository, read_registry, write_registry
2) Добавляем ранер: security-runner
3) Создаем переменные в CI/CD:
    - CI_USER (scan-token): visible & CI_TOKEN: masked
    - NVD_API_KEY: masked, get api from: https://nvd.nist.gov/developers/request-an-api-key
    - CONVERTER: file, visible, get data from converter.py
