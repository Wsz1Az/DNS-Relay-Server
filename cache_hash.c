#include "cache_hash.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// 哈希表全局变量
static HashTable cache_table = {NULL, 0, 0, 0.75};
static unsigned long long access_counter = 0;
static CacheStats cache_stats = {0};

// 哈希函数实现
static size_t hash_function(const char* domain, int type, int client_id) {
    size_t hash = 5381;
    int c;
    
    // 计算域名的哈希值
    while ((c = *domain++)) {
        hash = ((hash << 5) + hash) + c;
    }
    
    // 将类型也加入哈希计算
    hash = ((hash << 5) + hash) + type;
    
    // 将客户端ID加入哈希计算
    hash = ((hash << 5) + hash) + client_id;
    
    return hash;
}

// 初始化哈希表
int init_hash_table(size_t initial_size) {
    cache_table.size = initial_size;
    cache_table.count = 0;
    cache_table.load_factor = 0.75;
    
    cache_table.table = (HashNode**)calloc(initial_size, sizeof(HashNode*));
    if (!cache_table.table) {
        fprintf(stderr, "分配哈希表内存失败\n");
        return -1;
    }
    
    return 0;
}

// 重新哈希，哈希表太满的话可以扩容
int rehash() {
    size_t new_size = cache_table.size * 2;
    HashNode** new_table = (HashNode**)calloc(new_size, sizeof(HashNode*));
    if (!new_table) {
        fprintf(stderr, "分配新哈希表内存失败\n");
        return -1;
    }
    
    // 重新插入所有节点
    for (size_t i = 0; i < cache_table.size; i++) {
        HashNode* node = cache_table.table[i];
        while (node) {
            HashNode* next = node->next;
            size_t new_index = hash_function(node->domain, node->type, node->client_id) % new_size;
            
            node->next = new_table[new_index];
            new_table[new_index] = node;
            
            node = next;
        }
    }
    
    free(cache_table.table);
    cache_table.table = new_table;
    cache_table.size = new_size;
    
    return 0;
}

// 在哈希表中查找
HashNode* find_in_hash_table(const char* domain, int type, int client_id) {
    if (!cache_table.table) {
        printf("缓存表未初始化\n");
        return NULL;
    }
    
    size_t index = hash_function(domain, type, client_id) % cache_table.size;
    printf("正在查找缓存 - 域名: %s, 类型: %d, 客户端ID: %d, 哈希索引: %zu\n", 
           domain, type, client_id, index);
    
    HashNode* node = cache_table.table[index];
    while (node) {
        printf("比较节点 - 域名: %s, 类型: %d, 客户端ID: %d\n", 
               node->domain, node->type, node->client_id);
        if (strcmp(node->domain, domain) == 0 && 
            node->type == type && 
            node->client_id == client_id) {
            printf("找到缓存匹配！IP: %s\n", node->ip);
            return node;
        }
        node = node->next;
    }
    
    printf("未找到缓存匹配\n");
    return NULL;
}

// 添加到哈希表
int add_to_hash_table(const char* domain, const char* ip, int type, int client_id) {
    printf("正在添加缓存 - 域名: %s, IP: %s, 类型: %d, 客户端ID: %d\n", 
           domain, ip, type, client_id);

    if (!cache_table.table) {
        printf("缓存表未初始化，正在初始化...\n");
        if (init_hash_table(1000) != 0) {
            printf("初始化缓存表失败\n");
            return -1;
        }
    }
    
    // 检查是否需要重新哈希
    if ((double)cache_table.count / cache_table.size >= cache_table.load_factor) {
        printf("缓存表需要扩容，正在重新哈希...\n");
        if (rehash() != 0) {
            printf("重新哈希失败\n");
            return -1;
        }
    }
    
    size_t index = hash_function(domain, type, client_id) % cache_table.size;
    
    // 检查是否已存在
    HashNode* existing = find_in_hash_table(domain, type, client_id);
    if (existing) {
        printf("更新现有缓存记录\n");
        //更新现有节点
        strncpy(existing->ip, ip, sizeof(existing->ip) - 1);
        existing->ip[sizeof(existing->ip) - 1] = '\0';
        existing->timestamp = time(NULL);
        existing->last_access = ++access_counter;
        existing->access_count++;
        return 0;
    }
    
    // 创建新节点
    HashNode* new_node = (HashNode*)malloc(sizeof(HashNode));
    if (!new_node) {
        printf("分配新哈希节点内存失败\n");
        return -1;
    }
    
    strncpy(new_node->domain, domain, sizeof(new_node->domain) - 1);
    new_node->domain[sizeof(new_node->domain) - 1] = '\0';
    strncpy(new_node->ip, ip, sizeof(new_node->ip) - 1);
    new_node->ip[sizeof(new_node->ip) - 1] = '\0';
    new_node->client_id = client_id;
    new_node->type = type;
    new_node->timestamp = time(NULL);
    new_node->last_access = ++access_counter;
    new_node->access_count = 1;
    
    // 插入到链表头部
    new_node->next = cache_table.table[index];
    cache_table.table[index] = new_node;
    cache_table.count++;
    
    printf("成功添加新缓存记录，当前缓存数量: %zu\n", cache_table.count);
    return 0;
}

// 从哈希表中删除
int remove_from_hash_table(const char* domain, int type, int client_id) {
    if (!cache_table.table) return -1;
    
    size_t index = hash_function(domain, type, client_id) % cache_table.size;
    HashNode* node = cache_table.table[index];
    HashNode* prev = NULL;
    
    while (node) {
        if (strcmp(node->domain, domain) == 0 && 
            node->type == type && 
            node->client_id == client_id) {
            if (prev) {
                prev->next = node->next;
            } else {
                cache_table.table[index] = node->next;
            }
            free(node);
            cache_table.count--;
            return 0;
        }
        prev = node;
        node = node->next;
    }
    
    return -1;
}

// 清理哈希表
void cleanup_hash_table() {
    if (!cache_table.table) return;
    
    for (size_t i = 0; i < cache_table.size; i++) {
        HashNode* node = cache_table.table[i];
        while (node) {
            HashNode* next = node->next;
            free(node);
            node = next;
        }
    }
    
    free(cache_table.table);
    cache_table.table = NULL;
    cache_table.size = 0;
    cache_table.count = 0;
}

// 获取缓存数量
size_t get_cache_count(void) {
    return cache_table.count;
}

// 获取缓存统计信息
CacheStats* get_cache_stats(void) {
    return &cache_stats;
}

// 更新缓存统计
void update_cache_stats(int hit, int expired) {
    cache_stats.total_queries++;
    if (hit) {
        cache_stats.hits++;
    } 
    else if (expired) {
        cache_stats.expired++;
    } 
    else {
        cache_stats.misses++;
    }
    
    cache_stats.hit_rate = (double)cache_stats.hits / cache_stats.total_queries * 100.0;
} 