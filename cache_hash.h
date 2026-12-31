#ifndef CACHE_HASH_H
#define CACHE_HASH_H

#include <time.h>
#include <stddef.h>

// 哈希表节点结构
typedef struct HashNode {
    char domain[256];           // 域名，最大长度255字符+结束符
    int type;                   // DNS记录类型（A、AAAA、MX、PTR等）
    char ip[46];               // IP地址，支持IPv4和IPv6格式
    time_t timestamp;          // 记录创建/更新时间戳
    unsigned long long last_access;  // 最后访问时间计数器
    unsigned long long access_count; // 访问次数计数器
    int client_id;             // 客户端编号
    struct HashNode* next;     // 指向下一个节点的指针（处理哈希冲突）
} HashNode;

// 哈希表结构
typedef struct {
    HashNode** table;     // 哈希表数组，每个元素是一个HashNode指针
    size_t size;         // 哈希表的总大小（桶的数量）
    size_t count;        // 当前存储的节点数量
    double load_factor;  // 负载因子，用于判断是否需要扩容
} HashTable;

// 缓存统计结构
typedef struct {
    unsigned long long hits;          // 缓存命中次数
    unsigned long long misses;        // 缓存未命中次数
    unsigned long long expired;       // 缓存过期次数
    unsigned long long total_queries; // 总查询次数
    double hit_rate;                 // 缓存命中率
    double avg_response_time;        // 平均响应时间
} CacheStats;

// 函数声明
int init_hash_table(size_t initial_size);
int rehash();
HashNode* find_in_hash_table(const char* domain, int type, int client_id);
int add_to_hash_table(const char* domain, const char* ip, int type, int client_id);
int remove_from_hash_table(const char* domain, int type, int client_id);
void cleanup_hash_table();

// 获取缓存统计信息
size_t get_cache_count(void);
CacheStats* get_cache_stats(void);
void update_cache_stats(int hit, int expired);

#endif // CACHE_HASH_H 