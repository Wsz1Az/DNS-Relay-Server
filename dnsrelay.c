#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdarg.h>

// Windows Socket头文件
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
typedef int socklen_t;
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#endif

// 项目头文件
#include "dns_parser.h"
#include "dns_table.h"
#include "cache_hash.h"

// 函数前向声明
void log_message(int level, const char* format, ...);
void handle_dns_query(int sockfd, const unsigned char* buffer, int len, struct sockaddr_in* client_addr, socklen_t addr_len);

// 性能统计相关变量
static unsigned long long total_queries = 0;
static unsigned long long total_processed_queries = 0;
static double total_response_time = 0.0;

// Windows性能计数器相关变量
#ifdef _WIN32
static BOOL has_perf_counter = FALSE; //用于标记是否已经初始化了Windows高性能计数器
static LARGE_INTEGER frequency;       // frequency用于存储系统的高精度计时器频率（每秒的计数次数）
#endif

// 线程相关定义
#define THREAD_COUNT 16            // 线程数量
#ifdef _WIN32
static HANDLE thread_handles[THREAD_COUNT];
#else
static pthread_t pthread_ids[THREAD_COUNT];
#endif

#define PORT 53                    // DNS服务端口
#define BUFFER_SIZE 1024           // 缓冲区大小
#define MAX_CACHE_SIZE 1000       // 最大缓存数量
#define CACHE_TIMEOUT 300         // 缓存超时时间(秒)

#define UPSTREAM_DNS_IP "8.8.8.8" // 上游DNS服务器
#define UPSTREAM_DNS_PORT 53      // 上游DNS端口

// 日志级别定义
#define LOG_LEVEL_DEBUG 0
#define LOG_LEVEL_INFO  1
#define LOG_LEVEL_ERROR 2

// 当前日志级别
static int current_log_level = LOG_LEVEL_INFO;

// 日志缓冲区大小
#define LOG_BUFFER_SIZE 1024
static char log_buffer[LOG_BUFFER_SIZE];
static int log_buffer_pos = 0;

// 是否输出转发成功的日志
static int log_forward_success = 0;

// 客户端管理相关定义
#define MAX_CLIENTS 1000
#define CLIENT_TIMEOUT 300  // 客户端超时时间（秒）

struct ClientInfo {
    char ip[INET_ADDRSTRLEN];
    int port;
    int id;
    time_t last_access;
};

static struct ClientInfo client_map[MAX_CLIENTS];
static int client_count = 0;
static int next_client_id = 1;

//缓存结构
typedef struct {
    char domain[256];
    char ip[46];
    int type;
    time_t timestamp;
    unsigned long long last_access;  // 用于LRU策略
    unsigned long long access_count; // 访问计数
} DNSCache;

// 全局变量
static DNSCache dns_cache[MAX_CACHE_SIZE];
static int cache_count = 0;
static unsigned long long access_counter = 0;  // 用于LRU策略

// Windows专用初始化函数
#ifdef _WIN32
void init_winsock() {
    WSADATA wsaData;    // Windows Socket API 数据结构
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        fprintf(stderr, "WSAStartup初始化失败\n");
        exit(EXIT_FAILURE);
    }
}
#endif

// 初始化UDP socket
int create_udp_socket() {
    // 创建socket
#ifdef _WIN32
    //AF_INET: IPv4地址族,SOCK_DGRAM: UDP协议
    SOCKET sockfd = socket(AF_INET, SOCK_DGRAM, 0);
#else
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
#endif

    if (sockfd == INVALID_SOCKET) {
        log_message(LOG_LEVEL_ERROR, "创建UDP套接字失败，程序退出");
        return -1;
    }

    // 设置socket选项
    int opt = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt)) < 0) {
        perror("设置套接字选项失败");
        return -1;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    // 设置服务器地址为IPv4
    server_addr.sin_family = AF_INET;
    // 设置服务器地址为本地地址
    server_addr.sin_addr.s_addr = INADDR_ANY;
    // 设置服务器端口号
    server_addr.sin_port = htons(PORT);

    // 绑定socket到设置的服务器地址
    if (bind(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("绑定套接字失败");
        return -1;
    }
    return sockfd;
}


// 缓存检查函数
const char* check_cache(const char* domain, int type, int client_id) {
    time_t current_time = time(NULL);
    HashNode* node = find_in_hash_table(domain, type, client_id);
    
    if (node) {
        // 检查缓存是否过期
        if (current_time - node->timestamp < CACHE_TIMEOUT) {
            // 更新访问信息
            node->last_access = ++access_counter;
            node->access_count++;
            
            // 更新缓存统计信息，表示命中且未过期
            update_cache_stats(1, 0);
            return node->ip;
        } 
        else {
            // 未命中，缓存过期
            update_cache_stats(0, 1);
            remove_from_hash_table(domain, type, client_id);
            return NULL;
        }
    }
    
    // 如果没有找到请求类型的记录，尝试查找CNAME记录
    if (type != DNS_TYPE_CNAME) {
        node = find_in_hash_table(domain, DNS_TYPE_CNAME, client_id);
        if (node && current_time - node->timestamp < CACHE_TIMEOUT) {
            // 找到CNAME记录，更新统计
            node->last_access = ++access_counter;
            node->access_count++;
            update_cache_stats(1, 0);
            
            // 递归查找CNAME指向的记录
            return check_cache(node->ip, type, client_id);
        }
    }
    
    // 缓存未命中，没找到记录
    update_cache_stats(0, 0);
    return NULL;
}

// 缓存添加函数
void add_to_cache(const char* domain, const char* ip, int type, int client_id) {
    if (add_to_hash_table(domain, ip, type, client_id) != 0) {
        log_message(LOG_LEVEL_ERROR, "添加到缓存失败: %s (客户端ID: %d)", domain, client_id);
        return;
    }
    
    // 定期输出缓存统计信息
    CacheStats* stats = get_cache_stats();
    if (stats->total_queries % 100 == 0) {
        log_message(LOG_LEVEL_INFO, 
                   "缓存统计 - 大小: %zu/%d, 命中率: %.2f%%, 命中: %llu, 未命中: %llu, 过期: %llu",
                   get_cache_count(), MAX_CACHE_SIZE, stats->hit_rate,
                   stats->hits, stats->misses, stats->expired);
    }
}

// 清理超时的客户端
static void cleanup_timeout_clients() {
    time_t current_time = time(NULL);
    for (int i = 0; i < client_count; i++) {
        if (current_time - client_map[i].last_access > CLIENT_TIMEOUT) {
            // 将最后一个客户端移到当前位置
            if (i < client_count - 1) {
                client_map[i] = client_map[client_count - 1];
            }
            client_count--;
            i--;  // 重新检查当前位置
        }
    }
}

// 获取或分配客户端ID
static int get_client_id(const char* ip, int port) {
    time_t current_time = time(NULL);
    
    // 定期清理超时客户端
    if (current_time % 10 == 0) {  // 每10秒清理一次
        cleanup_timeout_clients();
    }
    
    // 查找现有客户端
    for (int i = 0; i < client_count; i++) {
        if (strcmp(client_map[i].ip, ip) == 0 && client_map[i].port == port) {
            client_map[i].last_access = current_time;  // 更新最后访问时间
            return client_map[i].id;
        }
    }
    
    // 如果是新客户端，分配新ID
    if (client_count < MAX_CLIENTS) {
        strncpy(client_map[client_count].ip, ip, INET_ADDRSTRLEN - 1);
        client_map[client_count].ip[INET_ADDRSTRLEN - 1] = '\0';
        client_map[client_count].port = port;
        client_map[client_count].id = next_client_id++;
        client_map[client_count].last_access = current_time;
        
        // 如果ID超过1000，重置为1
        if (next_client_id > 1000) {
            next_client_id = 1;
        }
        
        client_count++;
        return client_map[client_count - 1].id;
    }
    
    // 如果达到最大客户端数，返回0表示错误
    return 0;
}

// 将查询转发到上游DNS服务器
int forward_query(const unsigned char* query, int query_len, unsigned char* response, int* response_len) {
    //创建上游DNS服务器的socket
#ifdef _WIN32
    SOCKET upstream_sockfd = socket(AF_INET, SOCK_DGRAM, 0);
#else
    int upstream_sockfd = socket(AF_INET, SOCK_DGRAM, 0);
#endif

    if (upstream_sockfd == INVALID_SOCKET) {
        perror("创建上游套接字失败");
        return -1;
    }
    //设置上游DNS服务器地址
    struct sockaddr_in upstream_addr;
    memset(&upstream_addr, 0, sizeof(upstream_addr));
    upstream_addr.sin_family = AF_INET;
    upstream_addr.sin_port = htons(UPSTREAM_DNS_PORT);
    //解析上游DNS服务器的IP地址
#ifdef _WIN32
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    int sa_len = sizeof(sa);

    //WSAStringToAddressA: Windows特有的函数，用于将IP地址字符串转换为网络地址结构
    if (WSAStringToAddressA((LPSTR)UPSTREAM_DNS_IP, AF_INET, NULL, (LPSOCKADDR)&sa, &sa_len) != 0) {
        int error = WSAGetLastError();
        fprintf(stderr, "无效的上游DNS IP地址: %s (错误: %d)\n", UPSTREAM_DNS_IP, error);
        closesocket(upstream_sockfd);
        return -1;
    }
    upstream_addr.sin_addr = sa.sin_addr;
#else
    if (inet_pton(AF_INET, UPSTREAM_DNS_IP, &upstream_addr.sin_addr) <= 0) {
        perror("无效的上游DNS IP地址");
        close(upstream_sockfd);
        return -1;
    }
#endif

    // 设置接收超时
#ifdef _WIN32
    DWORD timeout = 5000; // 5秒
    if (setsockopt(upstream_sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) < 0) {
        fprintf(stderr, "设置接收超时失败: %d\n", WSAGetLastError());
    }
#else
    struct timeval tv;
    tv.tv_sec = 5; // 5秒
    tv.tv_usec = 0;
    if (setsockopt(upstream_sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv)) < 0) {
        perror("设置接收超时失败");
    }
#endif

    // 发送查询到上游服务器
    if (sendto(upstream_sockfd, (const char*)query, query_len, 0, (struct sockaddr*)&upstream_addr, sizeof(upstream_addr)) < 0) {
        fprintf(stderr, "向上游发送失败: %d\n", WSAGetLastError());
        closesocket(upstream_sockfd);
        return -1;
    }

    // 接收上游服务器的响应
    socklen_t addr_len = sizeof(upstream_addr);
    int recv_len = recvfrom(upstream_sockfd, (char*)response, BUFFER_SIZE, 0, (struct sockaddr*)&upstream_addr, &addr_len);

    if (recv_len < 0) {
#ifdef _WIN32
        int wsa_error = WSAGetLastError();
        if (wsa_error == WSAEWOULDBLOCK) {
            fprintf(stderr, "接收上游数据超时\n");
        } 
        else {
            fprintf(stderr, "接收上游数据失败: %d\n", wsa_error);
        }
        closesocket(upstream_sockfd);
#else
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            fprintf(stderr, "接收上游数据超时\n");
        } else {
            perror("接收上游数据失败");
        }
        close(upstream_sockfd);
#endif
        return -1;
    }
    
    *response_len = recv_len;

#ifdef _WIN32
    closesocket(upstream_sockfd);
#else
    close(upstream_sockfd);
#endif
    
    return 0;
}

// 获取当前时间（毫秒）
double get_current_time_ms() {
#ifdef _WIN32
    if (!has_perf_counter) {
        has_perf_counter = QueryPerformanceFrequency(&frequency);
    }
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1000.0 / (double)frequency.QuadPart;
#else 
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
#endif
}

// 更新性能统计
void update_performance_stats(double response_time) {
    //累加总响应时间和已处理查询次数
    total_response_time += response_time;
    total_processed_queries++;
    
    // 每处理100个查询输出一次统计信息
    if (total_processed_queries % 100 == 0) {
        double avg_response_time = total_response_time / total_processed_queries;
        CacheStats* stats = get_cache_stats();
        double cache_hit_rate = stats->hit_rate;    
        log_message(LOG_LEVEL_INFO,  "性能统计 - 平均响应时间: %.2f 毫秒, 缓存命中率: %.2f%%",avg_response_time, cache_hit_rate);
    }
}

// 线程处理函数
#ifdef _WIN32
DWORD WINAPI handle_query_thread(LPVOID arg) {
#else
void* handle_query_thread(void* arg) {
#endif
    int* sockfd_ptr = (int*)arg;
    int sockfd = *sockfd_ptr;
    struct sockaddr_in client_addr;
    socklen_t client_addr_len = sizeof(client_addr);
    unsigned char buffer[BUFFER_SIZE];

    while (1) {
        memset(buffer, 0, sizeof(buffer));
        memset(&client_addr, 0, sizeof(client_addr));
        client_addr_len = sizeof(client_addr);

        // 接收DNS查询
        int recv_len = recvfrom(sockfd, (char*)buffer, sizeof(buffer), 0, (struct sockaddr*)&client_addr, &client_addr_len);
        
        if (recv_len < 0) {
#ifdef _WIN32
            int error = WSAGetLastError();
            if (error != WSAEWOULDBLOCK) {
                log_message(LOG_LEVEL_ERROR, "接收数据失败: %d", error);
            }
#else
            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                log_message(LOG_LEVEL_ERROR, "接收数据失败: %s", strerror(errno));
            }
#endif
            continue;
        }

        // 处理DNS查询
        handle_dns_query(sockfd, buffer, recv_len, &client_addr, client_addr_len);
    }

#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

// 处理DNS查询
// sockfd: 服务器socket文件描述符 buffer: 接收到的DNS查询数据包 len: 数据包长度 client_addr: 客户端地址信息 addr_len: 地址结构长度
void handle_dns_query(int sockfd, const unsigned char* buffer, int len, struct sockaddr_in* client_addr, socklen_t addr_len) {
    double start_time = get_current_time_ms();
    total_queries++;
    
    // 获取客户端IP和端口
    char client_ip[INET_ADDRSTRLEN];
#ifdef _WIN32
    DWORD ip_len = INET_ADDRSTRLEN;
    if (WSAAddressToStringA((LPSOCKADDR)client_addr, sizeof(struct sockaddr_in), NULL, client_ip, &ip_len) != 0) {
        strcpy(client_ip, "unknown");
    }
#else
    if (inet_ntop(AF_INET, &(client_addr->sin_addr), client_ip, INET_ADDRSTRLEN) == NULL) {
        strcpy(client_ip, "unknown");
    }
#endif
    int client_port = ntohs(client_addr->sin_port);
    
    // 获取或分配客户端ID
    int client_id = get_client_id(client_ip, client_port);
    if (client_id == 0) {
        log_message(LOG_LEVEL_ERROR, "达到最大客户端数量限制");
        return;
    }
    
    // 解析域名
    int offset = sizeof(DNS_Header);
    char* domain = parse_domain_name(buffer, &offset);
    if (!domain) {
        log_message(LOG_LEVEL_ERROR, "解析域名失败 (客户端ID: %d)", client_id);
        return;
    }

    //记录查询日志
    FILE *log_fp = fopen("query_log.txt", "a");
    if (log_fp) {
        fprintf(log_fp, "%s [客户端ID: %d]\n", domain, client_id);
        fclose(log_fp);
    }

    // 获取查询类型
    uint16_t qtype = ntohs(*(uint16_t*)(buffer + offset));
    log_message(LOG_LEVEL_INFO, "收到域名查询: %s (类型: %d) [客户端ID: %d]", domain, qtype, client_id);

    // 检查缓存
    const char* cached_ip = check_cache(domain, qtype, client_id);
    if (cached_ip) {
        log_message(LOG_LEVEL_INFO, "在缓存中找到: %s (类型: %d) -> %s [客户端ID: %d]", 
                   domain, qtype, cached_ip, client_id);
        unsigned char response[BUFFER_SIZE];
        int response_len;
        
        switch (qtype) {
            case DNS_TYPE_A:
                build_dns_response(buffer, cached_ip, response, &response_len, len);
                break;
            case DNS_TYPE_AAAA:
                build_aaaa_response(buffer, cached_ip, response, &response_len, len);
                break;
            case DNS_TYPE_MX:
                build_mx_response(buffer, cached_ip, 10, response, &response_len, len);
                break;
            case DNS_TYPE_PTR:
                build_ptr_response(buffer, cached_ip, response, &response_len, len);
                break;
            default:
                log_message(LOG_LEVEL_ERROR, "不支持的缓存记录类型: %d [客户端ID: %d]", qtype, client_id);
                free(domain);
                return;
        }

        //将DNS响应发送回客户端
        if (sendto(sockfd, (char*)response, response_len, 0, (struct sockaddr*)client_addr, addr_len) < 0) {
            log_message(LOG_LEVEL_ERROR, "发送缓存响应失败 [客户端ID: %d]", client_id);
        }
        free(domain);
        return;
    }

    // 查找本地DNS记录
    DNS_Record* record = lookup_record(domain, qtype);
    if (record) {
        log_message(LOG_LEVEL_INFO, "找到本地记录: %s (类型: %d) -> %s [客户端ID: %d]", 
                   domain, qtype, record->ip, client_id);
        
        unsigned char response[BUFFER_SIZE];
        int response_len;

        // 不良网站拦截 (0.0.0.0)
        if (qtype == DNS_TYPE_A && strcmp(record->ip, "0.0.0.0") == 0) {
            log_message(LOG_LEVEL_INFO, "拦截域名: %s [客户端ID: %d]", domain, client_id);
            memcpy(response, buffer, sizeof(DNS_Header));
            DNS_Header *resp_header = (DNS_Header*)response;
            resp_header->flags = htons(0x8183); // 这个标志位告诉客户端此域名不存在
            resp_header->ancount = htons(0); 
            resp_header->nscount = htons(0);  
            resp_header->arcount = htons(0);  
            response_len = sizeof(DNS_Header) + copy_question_section(buffer, response, len);
        }
        else {
            switch (qtype) {
                case DNS_TYPE_A:
                    build_dns_response(buffer, record->ip, response, &response_len, len);
                    break;
                case DNS_TYPE_AAAA:
                    build_aaaa_response(buffer, record->ip, response, &response_len, len);
                    break;
                case DNS_TYPE_MX:
                    build_mx_response(buffer, record->ip, record->preference, response, &response_len, len);
                    break;
                case DNS_TYPE_PTR:
                    build_ptr_response(buffer, record->ip, response, &response_len, len);
                    break;
                default:
                    log_message(LOG_LEVEL_ERROR, "不支持的本地记录类型: %d. 正在转发... [客户端ID: %d]", qtype, client_id);
                    goto forward;
            }
        }
        
        if (response_len > 0) {
            log_message(LOG_LEVEL_DEBUG, "正在发送响应: %s (类型: %d) [客户端ID: %d]", domain, qtype, client_id);
            if (sendto(sockfd, (char*)response, response_len, 0, (struct sockaddr*)client_addr, addr_len) < 0) {
                log_message(LOG_LEVEL_ERROR, "发送本地响应失败 [客户端ID: %d]", client_id);
            }
            // 添加到缓存
            add_to_cache(domain, record->ip, qtype, client_id);
        }
    } 
    else {
        log_message(LOG_LEVEL_INFO, "未找到本地记录: %s (类型: %d). 正在转发... [客户端ID: %d]", 
                   domain, qtype, client_id);
        
        unsigned char upstream_response[BUFFER_SIZE];
        int upstream_response_len;
        
forward:
        if (forward_query(buffer, len, upstream_response, &upstream_response_len) == 0) {
            // 解析上游响应中的IP地址
            DNS_Header* response_header = (DNS_Header*)upstream_response;
            log_message(LOG_LEVEL_DEBUG, "从上游服务器收到响应，回答数量: %d", ntohs(response_header->ancount));
            
            if (ntohs(response_header->ancount) > 0) {
                // 跳过问题部分
                int response_offset = sizeof(DNS_Header);
                char* response_domain = parse_domain_name(upstream_response, &response_offset);
                if (response_domain) {
                    response_offset += 4; // 跳过 QTYPE 和 QCLASS
                    
                    // 跳过回答部分的域名（压缩指针）
                    if ((upstream_response[response_offset] & 0xC0) == 0xC0) {
                        response_offset += 2;
                    } else {
                        char* answer_domain = parse_domain_name(upstream_response, &response_offset);
                        if (answer_domain) {
                            free(answer_domain);
                        }
                    }
                    
                    // 获取回答部分的类型
                    uint16_t answer_type = ntohs(*(uint16_t*)(upstream_response + response_offset));
                    response_offset += 2; // 跳过类型
                    response_offset += 2; // 跳过类别
                    response_offset += 4; // 跳过 TTL
                    uint16_t rdlength = ntohs(*(uint16_t*)(upstream_response + response_offset));
                    response_offset += 2;
                    
                    // 提取IP地址或CNAME
                    char ip_str[46] = {0}; // 足够存储IPv4或IPv6地址
                    if (answer_type == DNS_TYPE_A && rdlength == 4) {
                        struct in_addr addr;
                        memcpy(&addr.s_addr, upstream_response + response_offset, 4);
#ifdef _WIN32
                        struct sockaddr_in sa;
                        sa.sin_family = AF_INET;
                        sa.sin_addr = addr;
                        DWORD ip_str_len = sizeof(ip_str);
                        if (WSAAddressToStringA((LPSOCKADDR)&sa, sizeof(sa), NULL, ip_str, &ip_str_len) == 0) {
                            log_message(LOG_LEVEL_DEBUG, "解析IPv4记录: %s -> %s", response_domain, ip_str);
                            add_to_cache(response_domain, ip_str, answer_type, client_id);
                        }
#else
                        if (inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)) != NULL) {
                            log_message(LOG_LEVEL_DEBUG, "解析IPv4记录: %s -> %s", response_domain, ip_str);
                            add_to_cache(response_domain, ip_str, answer_type, client_id);
                        }
#endif
                    } 
                    else if (answer_type == DNS_TYPE_AAAA && rdlength == 16) {
                        struct in6_addr addr6;
                        memcpy(&addr6, upstream_response + response_offset, 16);
#ifdef _WIN32
                        struct sockaddr_in6 sa6;
                        sa6.sin6_family = AF_INET6;
                        memcpy(&sa6.sin6_addr, &addr6, 16);
                        DWORD ip_str_len = sizeof(ip_str);
                        if (WSAAddressToStringA((LPSOCKADDR)&sa6, sizeof(sa6), NULL, ip_str, &ip_str_len) == 0) {
                            log_message(LOG_LEVEL_DEBUG, "解析IPv6记录: %s -> %s", response_domain, ip_str);
                            add_to_cache(response_domain, ip_str, answer_type, client_id);
                        }
#else
                        if (inet_ntop(AF_INET6, &addr6, ip_str, sizeof(ip_str)) != NULL) {
                            log_message(LOG_LEVEL_DEBUG, "解析IPv6记录: %s -> %s", response_domain, ip_str);
                            add_to_cache(response_domain, ip_str, answer_type, client_id);
                        }
#endif
                    }
                    else if (answer_type == 5) { // CNAME记录
                        char* cname = parse_domain_name(upstream_response, &response_offset);
                        if (cname) {
                            log_message(LOG_LEVEL_DEBUG, "解析CNAME记录: %s -> %s", response_domain, cname);
                            add_to_cache(response_domain, cname, answer_type, client_id);
                            free(cname);
                        }
                    }
                    else {
                        log_message(LOG_LEVEL_DEBUG, "不支持的记录类型: %d", answer_type);
                    }
                    free(response_domain);
                }
            } else {
                log_message(LOG_LEVEL_DEBUG, "上游响应中没有回答记录");
            }
            
            if (sendto(sockfd, (char*)upstream_response, upstream_response_len, 0, (struct sockaddr*)client_addr, addr_len) < 0) {
                log_message(LOG_LEVEL_ERROR, "发送转发响应失败 [客户端ID: %d]", client_id);
            }
        } 
        else {
            log_message(LOG_LEVEL_ERROR, "转发失败. 发送服务器错误响应 [客户端ID: %d]", client_id);
            // 发送SERVFAIL响应
            unsigned char servfail_response[BUFFER_SIZE];
            memcpy(servfail_response, buffer, sizeof(DNS_Header));
            DNS_Header *resp_header = (DNS_Header*)servfail_response;
            resp_header->flags = htons(0x8582); //表示服务器错误
            resp_header->ancount = htons(0);
            resp_header->nscount = htons(0);
            resp_header->arcount = htons(0);
            int response_len = sizeof(DNS_Header) + copy_question_section(buffer, servfail_response, len);

            if (sendto(sockfd, (char*)servfail_response, response_len, 0, (struct sockaddr*)client_addr, addr_len) < 0) {
                log_message(LOG_LEVEL_ERROR, "发送服务器错误响应失败 [客户端ID: %d]", client_id);
            }
        }
    }

    free(domain);

    // 计算响应时间
    double end_time = get_current_time_ms();
    double elapsed = end_time - start_time;
    update_performance_stats(elapsed);
}

// 日志函数实现
void log_message(int level, const char* format, ...) {
    if (level < current_log_level) {
        return;
    }

    va_list args;
    va_start(args, format);
    
    char message[LOG_BUFFER_SIZE];
    vsnprintf(message, sizeof(message), format, args);
    
    va_end(args);

    // 获取当前时间
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_str[26];
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);

    // 输出日志
    fprintf(stderr, "[%s] %s\n", time_str, message);
}


int main() {
#ifdef _WIN32
    // 设置控制台输出代码页为UTF-8
    SetConsoleOutputCP(65001);
    init_winsock();
#endif
    // 加载DNS表
    load_dns_table("dns_table.txt");

    // 创建UDP socket
    int sockfd = create_udp_socket();
    if (sockfd < 0) {
        log_message(LOG_LEVEL_ERROR, "创建UDP套接字失败，程序退出");
        return 1;
    }

    // 启动多个线程处理查询
#ifdef _WIN32
    HANDLE threads[THREAD_COUNT];
#else
    pthread_t pthread_ids[THREAD_COUNT];
#endif

    for (int i = 0; i < THREAD_COUNT; i++) {
#ifdef _WIN32
        threads[i] = CreateThread(NULL, 0, handle_query_thread, &sockfd, 0, NULL);
        if (threads[i] == NULL) {
            log_message(LOG_LEVEL_ERROR, "创建线程 %d 失败: %d", i, GetLastError());
            return 1;
        }
#else
        if (pthread_create(&pthread_ids[i], NULL, handle_query_thread, &sockfd) != 0) {
            log_message(LOG_LEVEL_ERROR, "创建线程 %d 失败: %s", i, strerror(errno));
            return 1;
        }
#endif
    }

    // 等待线程结束（理论上不会结束）
#ifdef _WIN32
    WaitForMultipleObjects(THREAD_COUNT, threads, TRUE, INFINITE);
    for (int i = 0; i < THREAD_COUNT; i++) {
        CloseHandle(threads[i]);
    }
#else
    for (int i = 0; i < THREAD_COUNT; i++) {
        pthread_join(pthread_ids[i], NULL);
    }
#endif

    // 关闭socket
#ifdef _WIN32
    closesocket(sockfd);
#else
    close(sockfd);
#endif

    // 清理哈希表
    cleanup_hash_table();

    return 0;
}